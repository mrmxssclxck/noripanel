package panel

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"nori/internal/relay"
)

func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sshRun(client *ssh.Client, cmd string, stdin io.Reader) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	sess.Stdin = stdin
	var out bytes.Buffer
	sess.Stdout = &out
	sess.Stderr = &out
	if err := sess.Run(cmd); err != nil {
		msg := strings.TrimSpace(out.String())
		if msg != "" {
			return msg, fmt.Errorf("%w: %s", err, msg)
		}
		return msg, err
	}
	return out.String(), nil
}

// runPrivileged runs a shell command as root: directly for root, or via sudo -S (password on stdin)
// for a regular SSH user such as ubuntu.
func runPrivileged(client *ssh.Client, isRoot bool, password, cmd string) (string, error) {
	if isRoot {
		return sshRun(client, cmd, nil)
	}
	out, err := sshRun(client, "sudo -S -p '' sh -c "+shQuote(cmd), strings.NewReader(password+"\n"))
	if err != nil {
		return out, fmt.Errorf("нужен root или пользователь с sudo: %w", err)
	}
	return out, nil
}

func uploadTempFile(client *ssh.Client, path string, r io.Reader) error {
	_, err := sshRun(client, "cat > "+shQuote(path)+" && chmod 600 "+shQuote(path), r)
	return err
}

// authorizeLocalKey adds authorizedLine to the local sshUser's authorized_keys so the RU relay
// can connect back to this server using the generated key.
func authorizeLocalKey(sshUser, authorizedLine string) error {
	home := "/root"
	uid, gid := 0, 0
	if u, err := user.Lookup(sshUser); err == nil {
		home = u.HomeDir
		uid, _ = strconv.Atoi(u.Uid)
		gid, _ = strconv.Atoi(u.Gid)
	} else if sshUser != "root" {
		return fmt.Errorf("SSH-пользователь %q не найден на этом сервере", sshUser)
	}
	dir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700)
	if sshUser != "root" {
		_ = os.Chown(dir, uid, gid)
	}
	path := filepath.Join(dir, "authorized_keys")
	if err := appendAuthorizedKey(path, authorizedLine); err != nil {
		return err
	}
	if sshUser != "root" {
		_ = os.Chown(path, uid, gid)
	}
	return nil
}

func appendAuthorizedKey(path, authorizedLine string) error {
	existing, _ := os.ReadFile(path)
	keyFields := strings.Fields(authorizedLine)
	present := false
	for _, line := range strings.Split(string(existing), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && len(keyFields) >= 2 && f[0] == keyFields[0] && f[1] == keyFields[1] {
			present = true
			break
		}
	}
	if present {
		return nil
	}
	data := string(existing)
	if data != "" && !strings.HasSuffix(data, "\n") {
		data += "\n"
	}
	data += strings.TrimSpace(authorizedLine) + "\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func generateRelayKey() (privatePEM, authorizedLine []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, nil, err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(block), ssh.MarshalAuthorizedKey(sshPub), nil
}

func remoteArch(uname string) string {
	switch strings.TrimSpace(uname) {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	default:
		return strings.TrimSpace(uname)
	}
}

// ProvisionCascade connects to the RU entry VPS using its SSH password once, generates an
// ed25519 key, authorizes it on this panel server, installs the nori binary and starts the
// nori-relay systemd service on the RU server. The password is never stored.
func (s *Service) ProvisionCascade(ctx context.Context, password string) error {
	password = strings.TrimSpace(password)
	if password == "" {
		return errors.New("укажите пароль SSH на RU-сервере")
	}
	s.mu.Lock()
	cs := s.cascadeSettingsLocked()
	s.mu.Unlock()
	if cs.EntryHost == "" {
		return errors.New("укажите IP или домен входного узла (RU)")
	}
	if !cs.SSH {
		return errors.New("включите SSH-туннель для каскада")
	}
	if cs.TargetHost == "" {
		return errors.New("сначала укажите «Адрес сервера для подписок» (домен или IP этого VPS)")
	}
	if len(cs.Ports) == 0 {
		return errors.New("нет включённых инбаундов с портами для ретрансляции")
	}

	privatePEM, authorizedLine, err := generateRelayKey()
	if err != nil {
		return fmt.Errorf("сгенерировать SSH-ключ: %w", err)
	}

	hostKeyCB, err := relay.HostKeyCallback(filepath.Join(s.configDir, "ssh", "known_hosts"))
	if err != nil {
		return fmt.Errorf("known_hosts: %w", err)
	}
	entryUser := cs.EntrySSHUser
	if entryUser == "" {
		entryUser = defaultEntrySSHUser
	}
	sshCfg := &ssh.ClientConfig{
		User: entryUser,
		Auth: []ssh.AuthMethod{
			ssh.Password(password),
			ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = password
				}
				return answers, nil
			}),
		},
		HostKeyCallback: hostKeyCB,
		Timeout:         20 * time.Second,
	}
	addr := net.JoinHostPort(cs.EntryHost, strconv.Itoa(cs.EntrySSHPort))
	client, err := ssh.Dial("tcp", addr, sshCfg)
	if err != nil {
		if strings.Contains(err.Error(), "unable to authenticate") {
			return fmt.Errorf("не удалось войти на RU-сервер %s как %q по паролю: проверьте пользователя, пароль и разрешён ли вход по паролю на RU-сервере (PasswordAuthentication yes, PermitRootLogin yes для root): %w", addr, entryUser, err)
		}
		return fmt.Errorf("подключиться к RU-серверу %s по паролю: %w", addr, err)
	}
	defer client.Close()

	uname, err := sshRun(client, "uname -m", nil)
	if err != nil {
		return fmt.Errorf("проверить архитектуру RU-сервера: %w", err)
	}
	if arch := remoteArch(uname); arch != runtime.GOARCH {
		return fmt.Errorf("архитектура RU-сервера (%s) не совпадает с этим сервером (%s)", arch, runtime.GOARCH)
	}
	uidOut, err := sshRun(client, "id -u", nil)
	if err != nil {
		return fmt.Errorf("проверить права пользователя на RU-сервере: %w", err)
	}
	isRoot := strings.TrimSpace(uidOut) == "0"
	stamp := time.Now().UnixNano()
	run := func(cmd string) (string, error) {
		return runPrivileged(client, isRoot, password, cmd)
	}

	// Upload the private key to a temp file, then install it with root privileges.
	keyDir := filepath.Dir(cs.SSHKey)
	keyTmp := fmt.Sprintf("/tmp/nori-relay-key-%d", stamp)
	if err := uploadTempFile(client, keyTmp, bytes.NewReader(privatePEM)); err != nil {
		return fmt.Errorf("записать SSH-ключ на RU-сервер: %w", err)
	}
	keyCmd := fmt.Sprintf("mkdir -p %s && chmod 700 %s && install -m 600 %s %s && rm -f %s",
		shQuote(keyDir), shQuote(keyDir), shQuote(keyTmp), shQuote(cs.SSHKey), shQuote(keyTmp))
	if out, err := run(keyCmd); err != nil {
		if strings.TrimSpace(out) != "" {
			return fmt.Errorf("записать SSH-ключ на RU-сервер: %w: %s", err, strings.TrimSpace(out))
		}
		return fmt.Errorf("записать SSH-ключ на RU-сервер: %w", err)
	}

	// Upload the panel's nori binary (same architecture as this server) and install it.
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	bin, err := os.Open(exe)
	if err != nil {
		return fmt.Errorf("открыть бинарник nori: %w", err)
	}
	defer bin.Close()
	binTmp := fmt.Sprintf("/tmp/nori-relay-bin-%d", stamp)
	if err := uploadTempFile(client, binTmp, bin); err != nil {
		return fmt.Errorf("загрузить nori на RU-сервер: %w", err)
	}
	installCmd := fmt.Sprintf("install -m 0755 %s /usr/local/bin/nori && rm -f %s && /usr/local/bin/nori version", shQuote(binTmp), shQuote(binTmp))
	if out, err := run(installCmd); err != nil {
		if strings.TrimSpace(out) != "" {
			return fmt.Errorf("установить nori на RU-сервер: %w: %s", err, strings.TrimSpace(out))
		}
		return fmt.Errorf("установить nori на RU-сервер: %w", err)
	}

	target := cs.TargetHost
	if cs.SSHPort != 0 && cs.SSHPort != 22 {
		target = target + ":" + strconv.Itoa(cs.SSHPort)
	}
	parts := make([]string, len(cs.Ports))
	for i, p := range cs.Ports {
		parts[i] = strconv.Itoa(p)
	}
	portsArg := strings.Join(parts, ",")
	unit := fmt.Sprintf(`[Unit]
Description=NoriPanel entry relay (TCP+UDP forwarder)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/nori relay --ssh %s@%s --ssh-key %s --ssh-known-hosts /root/.ssh/known_hosts --ports %s --listen 0.0.0.0
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`, cs.SSHUser, target, cs.SSHKey, portsArg)
	unitTmp := fmt.Sprintf("/tmp/nori-relay-unit-%d", stamp)
	if err := uploadTempFile(client, unitTmp, strings.NewReader(unit)); err != nil {
		return fmt.Errorf("записать nori-relay.service: %w", err)
	}
	unitCmd := fmt.Sprintf("install -m 644 %s /etc/systemd/system/nori-relay.service && rm -f %s", shQuote(unitTmp), shQuote(unitTmp))
	if out, err := run(unitCmd); err != nil {
		if strings.TrimSpace(out) != "" {
			return fmt.Errorf("записать nori-relay.service: %w: %s", err, strings.TrimSpace(out))
		}
		return fmt.Errorf("записать nori-relay.service: %w", err)
	}
	if err := authorizeLocalKey(cs.SSHUser, string(authorizedLine)); err != nil {
		return fmt.Errorf("добавить ключ в authorized_keys: %w", err)
	}
	startCmd := "systemctl daemon-reload && systemctl enable nori-relay >/dev/null 2>&1 && systemctl restart nori-relay && sleep 1 && systemctl is-active --quiet nori-relay"
	if out, err := run(startCmd); err != nil {
		if strings.TrimSpace(out) != "" {
			return fmt.Errorf("запустить nori-relay на RU-сервере: %w: %s", err, strings.TrimSpace(out))
		}
		return fmt.Errorf("запустить nori-relay на RU-сервере: %w", err)
	}

	// Best-effort firewall rules on the RU server for the relay ports.
	var fw strings.Builder
	for _, p := range cs.Ports {
		fmt.Fprintf(&fw, "if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then ufw allow %d/tcp >/dev/null 2>&1 || true; ufw allow %d/udp >/dev/null 2>&1 || true; fi\n", p, p)
		fmt.Fprintf(&fw, "if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then firewall-cmd --permanent --add-port=%d/tcp >/dev/null 2>&1 || true; firewall-cmd --permanent --add-port=%d/udp >/dev/null 2>&1 || true; fi\n", p, p)
	}
	fw.WriteString("if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then firewall-cmd --reload >/dev/null 2>&1 || true; fi\n")
	if fw.Len() > 0 {
		fwTmp := fmt.Sprintf("/tmp/nori-relay-fw-%d", stamp)
		if err := uploadTempFile(client, fwTmp, strings.NewReader(fw.String())); err == nil {
			_, _ = run("sh " + shQuote(fwTmp) + " ; rm -f " + shQuote(fwTmp))
		}
	}
	_ = ctx
	return nil
}
