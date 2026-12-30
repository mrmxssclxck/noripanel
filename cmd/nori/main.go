package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"

	"nori/internal/api"
	"nori/internal/auth"
	"nori/internal/backup"
	"nori/internal/certs"
	"nori/internal/config"
	"nori/internal/cores"
	"nori/internal/db"
	"nori/internal/panel"
	"nori/internal/relay"
	"nori/internal/selfupdate"
	"nori/internal/sys"
	"nori/internal/xray"
)

// UpdateRepo is the default GitHub repository for `nori update` (override with -ldflags "-X main.UpdateRepo=owner/repo").
var UpdateRepo = "mrmxssclxck/noripanel"

func main() {
	if len(os.Args) < 2 {
		menu()
		return
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	var err error
	switch cmd {
	case "serve":
		err = cmdServe(args)
	case "status":
		err = cmdStatus()
	case "log", "logs":
		err = cmdLog(args)
	case "reset-password":
		err = runResetPassword(args)
	case "reset-2fa":
		err = runReset2FA(args)
	case "bbr":
		err = runBBR(args)
	case "core":
		err = runCore(args)
	case "cert":
		err = runCert(args)
	case "https":
		err = runHTTPS(args)
	case "ssh":
		err = runSSH(args)
	case "relay":
		err = runRelay(args)
	case "relay-agent":
		err = runRelayAgent(args)
	case "inbound":
		err = runInbound(args)
	case "user":
		err = runUser(args)
	case "update":
		err = runUpdate(args)
	case "backup":
		err = runBackup(args)
	case "restore":
		err = runRestore(args)
	case "help", "-h", "--help":
		printHelp()
	case "version", "-v", "--version":
		fmt.Println(config.Version)
	default:
		fmt.Fprintf(os.Stderr, "неизвестная команда: %s\n\n", cmd)
		printHelp()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}
}

func printHelp() {
	fmt.Printf(`NoriPanel %s — панель управления прокси-сервером

Использование:
  nori [команда]

Команды:
  serve [--listen 127.0.0.1:8080] [--tls-cert cert.pem --tls-key key.pem] [--http-redirect :80]
                                    запустить веб-панель; HTTPS берётся из настроек (nori https)
                                    или из флагов, --http-redirect включает редирект HTTP→HTTPS
  status                            состояние БД, службы, BBR и ядер
  log [N]                           последние N строк журнала (по умолчанию 100)
  reset-password [логин] [пароль]   сбросить пароль администратора
  reset-2fa [логин]                 отключить 2FA администратора
  bbr [status|enable|disable]       управление TCP BBR
  core [list|install <имя>|log <имя> [N]|apply]
                                    ядра: xray, sing-box, mita, mtg
  cert [list|issue <домен|IP> [--email ..] [--self-signed] [--fallback]|renew|remove <id>]
                                    TLS-сертификаты: Let's Encrypt для домена и IP (shortlived)
                                    или самоподписанные
  https [status|enable <домен|IP>|disable]
                                    HTTPS самой веб-панели с выбранным сертификатом
  ssh [status|key|enable <user@host[:port]> [--mode fallback|strict] [--local адрес]|disable]
                                    SSH-каскад Entry → Exit (SOCKS5 через SSH-туннель)
  inbound [list|add ...|remove <id>|enable <id>|disable <id>]
                                    инбаунды Xray (vless-reality, vless-xhttp-reality,
                                    vless-ws-tls, shadowsocks-2022)
  user [list|add <имя> [--limit-gb N] [--expire-days N]|remove <id>|enable <id>|disable <id>]
                                    пользователи и лимиты трафика
  relay --target <host> --ports <p1,p2,...> [--listen 0.0.0.0]
        relay --ssh <user@exit[:port]> [--ssh-key <file>] --ports <...>
                                    ретранслятор входного узла: напрямую или через SSH-туннель (RU → VPS с панелью)
  relay-agent [--listen 127.0.0.1:19090]
                                    UDP-over-SSH агент (запускается панелью на exit-VPS автоматически)
  update [--check] [--repo owner/repo]
                                    обновление из GitHub Releases (nori-linux-amd64/arm64),
                                    токен — /etc/nori/github-token или GITHUB_TOKEN
  version                           версия
  help                              эта справка

Без аргументов открывается интерактивное меню.
`, config.Version)
}

func openAuth() (*sql.DB, *auth.Service, error) {
	d, err := db.Open(config.DBPath())
	if err != nil {
		return nil, nil, err
	}
	a, err := auth.New(d)
	if err != nil {
		d.Close()
		return nil, nil, err
	}
	return d, a, nil
}

func openPanel() (*sql.DB, *panel.Service, error) {
	d, err := db.Open(config.DBPath())
	if err != nil {
		return nil, nil, err
	}
	return d, panel.NewDefault(d), nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", config.DefaultListen, "address to listen on")
	tlsCert := fs.String("tls-cert", "", "path to TLS certificate (PEM), overrides the panel HTTPS setting")
	tlsKey := fs.String("tls-key", "", "path to TLS private key (PEM), overrides the panel HTTPS setting")
	httpRedirect := fs.String("http-redirect", "", "address for HTTP→HTTPS redirects when HTTPS is active, e.g. :80")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		return errors.New("нужно указать и --tls-cert, и --tls-key")
	}
	gin.SetMode(gin.ReleaseMode)
	d, err := db.Open(config.DBPath())
	if err != nil {
		return err
	}
	defer d.Close()
	a, err := auth.New(d)
	if err != nil {
		return err
	}
	username, _, created, err := a.Bootstrap()
	if err != nil {
		return err
	}
	if created {
		// Do not print the initial password here: stdout goes to the systemd journal.
		fmt.Printf("Создан администратор %q. Задайте пароль командой: nori reset-password %s\n", username, username)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	p := panel.NewDefault(d)
	p.Start(ctx)
	defer p.Close()

	certPath, keyPath := *tlsCert, *tlsKey
	if certPath == "" {
		_, cPath, kPath, tlsErr := p.PanelTLS()
		if tlsErr != nil {
			fmt.Fprintln(os.Stderr, "предупреждение: HTTPS панели не настроен:", tlsErr)
		} else {
			certPath, keyPath = cPath, kPath
		}
	}
	useTLS := certPath != "" && keyPath != ""
	srv := &http.Server{
		Addr:              *listen,
		Handler:           api.New(d, a, p),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
	if useTLS {
		reloader := certs.NewReloader(certPath, keyPath)
		if err := reloader.Check(); err != nil {
			fmt.Fprintln(os.Stderr, "предупреждение: TLS-сертификат панели не загружен, панель работает по HTTP:", err)
			useTLS = false
		} else {
			// GetCertificate reloads the files after renewal, so HTTPS keeps working without a restart.
			srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: reloader.GetCertificate}
		}
	}
	errCh := make(chan error, 1)
	go func() {
		scheme, serve := "http", srv.ListenAndServe
		if useTLS {
			scheme, serve = "https", func() error { return srv.ListenAndServeTLS("", "") }
		}
		fmt.Printf("NoriPanel %s слушает %s://%s\n", config.Version, scheme, *listen)
		if err := serve(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	var redirectSrv *http.Server
	if useTLS && *httpRedirect != "" {
		// ACME HTTP-01 challenges share this listener, otherwise renewals could not bind port 80.
		hub := certs.NewHub()
		p.Certs().Hub = hub
		redirectSrv = &http.Server{
			Addr:              *httpRedirect,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    16 << 10,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if hub.Handle(w, r) {
					return
				}
				http.Redirect(w, r, httpsRedirectURL(*listen, r), http.StatusMovedPermanently)
			}),
		}
		go func() {
			fmt.Printf("HTTP→HTTPS редирект слушает %s\n", *httpRedirect)
			if err := redirectSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				fmt.Fprintln(os.Stderr, "предупреждение: HTTP-редирект не запущен:", err)
			}
		}()
	}
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := srv.Shutdown(shutdownCtx)
		if redirectSrv != nil {
			_ = redirectSrv.Shutdown(shutdownCtx)
		}
		return err
	}
}

// httpsRedirectURL builds the HTTPS URL for an HTTP request redirected to the panel's HTTPS listener.
func httpsRedirectURL(listen string, r *http.Request) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		host = h
	} else {
		// Host without a port; strip IPv6 brackets so JoinHostPort does not double them.
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	target := host
	if _, port, err := net.SplitHostPort(listen); err == nil && port != "" && port != "443" {
		target = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		target = "[" + host + "]"
	}
	return "https://" + target + r.URL.RequestURI()
}

func cmdStatus() error {
	fmt.Println("NoriPanel", config.Version)
	fmt.Println("Каталог конфигурации:", config.Dir())
	fmt.Println("База данных:", config.DBPath())
	if _, err := os.Stat(config.DBPath()); err != nil {
		fmt.Println("База данных ещё не создана. Запустите `nori serve`.")
	} else {
		d, a, err := openAuth()
		if err != nil {
			return err
		}
		defer d.Close()
		n, err := a.CountAdmins()
		if err != nil {
			return err
		}
		fmt.Println("Администраторов:", n)
	}
	fmt.Println("Служба nori:", sys.ServiceStatus())
	state, err := sys.BBRStatus()
	if err != nil {
		fmt.Println("BBR:", err)
	} else {
		status := "выключен"
		if state.Enabled {
			status = "включён"
		}
		fmt.Printf("BBR: %s (congestion=%s, qdisc=%s)\n", status, state.Congestion, state.Qdisc)
	}
	p := panel.NewDefault(nil)
	for _, c := range p.ListCores() {
		line := fmt.Sprintf("Ядро %s: ", c.Name)
		if !c.Installed {
			line += "не установлено"
		} else {
			line += "версия " + c.Version
			if c.Running {
				line += fmt.Sprintf(", запущено (pid %d)", c.PID)
			} else {
				line += ", остановлено"
			}
		}
		fmt.Println(line)
	}
	return nil
}

func cmdLog(args []string) error {
	lines := 100
	if len(args) > 0 {
		n, err := strconv.Atoi(args[0])
		if err != nil || n <= 0 {
			return errors.New("укажите число строк, например: nori log 200")
		}
		lines = n
	}
	out, err := sys.Journal(lines)
	if err != nil {
		return err
	}
	fmt.Print(out)
	return nil
}

func runResetPassword(args []string) error {
	username := "admin"
	password := ""
	if len(args) > 0 && args[0] != "" {
		username = args[0]
	}
	if len(args) > 1 {
		password = args[1]
	}
	d, a, err := openAuth()
	if err != nil {
		return err
	}
	defer d.Close()
	generated := password == ""
	newPassword, err := a.ResetPassword(username, password)
	if err != nil {
		if errors.Is(err, auth.ErrAdminNotFound) {
			return fmt.Errorf("администратор %q не найден (запустите `nori serve` для первичной настройки)", username)
		}
		return err
	}
	if generated {
		fmt.Printf("Пароль для %q сброшен: %s\nПри следующем входе потребуется сменить пароль.\n", username, newPassword)
	} else {
		fmt.Printf("Пароль для %q сброшен. При следующем входе потребуется сменить пароль.\n", username)
	}
	return nil
}

func runReset2FA(args []string) error {
	username := "admin"
	if len(args) > 0 && args[0] != "" {
		username = args[0]
	}
	d, a, err := openAuth()
	if err != nil {
		return err
	}
	defer d.Close()
	if err := a.Reset2FA(username); err != nil {
		if errors.Is(err, auth.ErrAdminNotFound) {
			return fmt.Errorf("администратор %q не найден", username)
		}
		return err
	}
	fmt.Printf("Двухфакторная аутентификация для %q отключена.\n", username)
	return nil
}

func runBBR(args []string) error {
	action := "status"
	if len(args) > 0 && args[0] != "" {
		action = args[0]
	}
	switch action {
	case "status":
		state, err := sys.BBRStatus()
		if err != nil {
			return err
		}
		status := "выключен"
		if state.Enabled {
			status = "включён"
		}
		fmt.Printf("TCP congestion control: %s\nDefault qdisc: %s\nBBR: %s\n", state.Congestion, state.Qdisc, status)
	case "enable":
		if err := sys.EnableBBR(); err != nil {
			return err
		}
		fmt.Println("BBR включён (tcp_bbr + fq).")
	case "disable":
		if err := sys.DisableBBR(); err != nil {
			return err
		}
		fmt.Println("BBR отключён (cubic + fq_codel).")
	default:
		return errors.New("использование: nori bbr [status|enable|disable]")
	}
	return nil
}

func runCore(args []string) error {
	action := "list"
	if len(args) > 0 && args[0] != "" {
		action = args[0]
	}
	d, p, err := openPanel()
	if err != nil {
		return err
	}
	defer d.Close()
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	switch action {
	case "list":
		for _, c := range p.ListCores() {
			state := "не установлено"
			if c.Installed {
				state = "версия " + c.Version
				if c.Running {
					state += fmt.Sprintf(", запущено (pid %d, перезапусков: %d)", c.PID, c.Restarts)
				} else {
					state += ", остановлено"
				}
			}
			fmt.Printf("%-9s %s\n", c.Name, state)
		}
	case "install":
		fs := flag.NewFlagSet("core install", flag.ContinueOnError)
		noApply := fs.Bool("no-apply", false, "only download and install the core binary, do not apply configs or start processes")
		if len(args) < 2 {
			return errors.New("использование: nori core install [--no-apply] <xray|sing-box|mita|mtg>")
		}
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		name := fs.Arg(0)
		if name == "" {
			return errors.New("использование: nori core install [--no-apply] <xray|sing-box|mita|mtg>")
		}
		fmt.Printf("Загрузка и проверка ядра %s…\n", name)
		var installed *cores.Installed
		var err error
		if *noApply {
			installed, err = p.InstallCoreOnly(ctx, name)
		} else {
			installed, err = p.InstallCore(ctx, name)
		}
		if err != nil {
			return err
		}
		fmt.Printf("Установлено: %s %s → %s\n", installed.Name, installed.Version, installed.Path)
	case "log":
		if len(args) < 2 {
			return errors.New("использование: nori core log <имя> [строк]")
		}
		lines := 100
		if len(args) > 2 {
			n, err := strconv.Atoi(args[2])
			if err != nil || n <= 0 {
				return errors.New("укажите число строк")
			}
			lines = n
		}
		out, err := p.CoreLog(args[1], lines)
		if err != nil {
			return err
		}
		fmt.Print(out)
	case "apply":
		if err := p.SyncXray(ctx); err != nil {
			return err
		}
		st := p.XrayStatus()
		fmt.Printf("Конфиг xray проверен и применён (запущено: %v, pid %d).\n", st.Running, st.PID)
	default:
		return errors.New("использование: nori core [list|install <имя>|log <имя> [N]|apply]")
	}
	return nil
}

func runCert(args []string) error {
	action := "list"
	if len(args) > 0 && args[0] != "" {
		action = args[0]
	}
	d, p, err := openPanel()
	if err != nil {
		return err
	}
	defer d.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	switch action {
	case "list":
		list, err := p.ListCerts()
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Println("Сертификатов нет.")
		}
		for _, c := range list {
			kind := "ACME"
			if c.SelfSigned {
				kind = "самоподписанный"
			}
			exp := "-"
			if c.ExpiresAt != nil {
				exp = c.ExpiresAt.Format("2006-01-02")
			}
			fmt.Printf("%d  %s  %s  до %s  (требует продления: %v)\n", c.ID, c.Domain, kind, exp, c.NeedsRenewal)
		}
	case "issue":
		fs := flag.NewFlagSet("cert issue", flag.ContinueOnError)
		email := fs.String("email", "", "email for ACME account")
		selfSigned := fs.Bool("self-signed", false, "generate a self-signed certificate")
		fallback := fs.Bool("fallback", false, "fall back to self-signed when ACME fails")
		if len(args) < 2 {
			return errors.New("использование: nori cert issue <домен> [--email a@b.c] [--self-signed] [--fallback]")
		}
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		domain := fs.Arg(0)
		if domain == "" {
			return errors.New("укажите домен")
		}
		res, err := p.IssueCert(ctx, panel.CertInput{Domain: domain, Email: *email, SelfSigned: *selfSigned, Fallback: *fallback})
		if err != nil {
			return err
		}
		kind := "ACME"
		if res.SelfSigned {
			kind = "самоподписанный"
		}
		fmt.Printf("Сертификат для %s выпущен (%s), действует до %s.\n", res.Domain, kind, res.ExpiresAt.Format("2006-01-02"))
	case "renew":
		n, err := p.RenewCerts(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("Продлено сертификатов: %d\n", n)
	case "remove":
		if len(args) < 2 {
			return errors.New("использование: nori cert remove <id>")
		}
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return errors.New("некорректный идентификатор")
		}
		if err := p.DeleteCert(id); err != nil {
			return err
		}
		fmt.Println("Сертификат удалён.")
	default:
		return errors.New("использование: nori cert [list|issue <домен> ...|renew|remove <id>]")
	}
	return nil
}

func runHTTPS(args []string) error {
	action := "status"
	if len(args) > 0 && args[0] != "" {
		action = args[0]
	}
	d, p, err := openPanel()
	if err != nil {
		return err
	}
	defer d.Close()
	switch action {
	case "status":
		domain, certPath, keyPath, err := p.PanelTLS()
		if err != nil {
			return err
		}
		if domain == "" {
			fmt.Println("HTTPS панели выключен (панель слушает HTTP; по умолчанию 127.0.0.1).")
			return nil
		}
		fmt.Printf("HTTPS панели включён: сертификат для %q (%s, %s)\n", domain, certPath, keyPath)
		fmt.Println("Запуск: `nori serve --listen 0.0.0.0:443` (редирект HTTP→HTTPS: добавьте `--http-redirect :80`).")
	case "enable":
		if len(args) < 2 || strings.TrimSpace(args[1]) == "" {
			return errors.New("использование: nori https enable <домен|IP>")
		}
		if err := p.SetPanelTLS(args[1]); err != nil {
			return err
		}
		fmt.Printf("HTTPS панели включён для %q. Перезапустите `nori serve` (например, с `--listen 0.0.0.0:443` и `--http-redirect :80`).\n", strings.TrimSpace(args[1]))
	case "disable":
		if err := p.SetPanelTLS(""); err != nil {
			return err
		}
		fmt.Println("HTTPS панели выключен. После перезапуска панель снова слушает HTTP.")
	default:
		return errors.New("использование: nori https [status|enable <домен|IP>|disable]")
	}
	return nil
}

func runUpdate(args []string) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	check := fs.Bool("check", false, "только проверить наличие обновления")
	repo := fs.String("repo", "", "GitHub-репозиторий owner/repo (по умолчанию NORI_REPO или встроенный)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	repoName := strings.TrimSpace(*repo)
	if repoName == "" {
		repoName = strings.TrimSpace(os.Getenv("NORI_REPO"))
	}
	if repoName == "" {
		repoName = UpdateRepo
	}
	if repoName == "" {
		return errors.New("не задан репозиторий обновлений: укажите --repo owner/repo или NORI_REPO")
	}
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		if b, err := os.ReadFile(filepath.Join(config.Dir(), "github-token")); err == nil {
			token = strings.TrimSpace(string(b))
		}
	}
	c := selfupdate.NewClient(repoName, token)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	if *check {
		rel, err := c.Latest(ctx)
		if err != nil {
			return err
		}
		if selfupdate.SameVersion(rel.TagName, config.Version) {
			fmt.Printf("Установлена последняя версия: %s\n", config.Version)
		} else {
			fmt.Printf("Доступна версия %s (установлена %s)\n", rel.TagName, config.Version)
		}
		return nil
	}
	if runtime.GOOS != "linux" {
		return errors.New("nori update поддерживается только на Linux")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	res, err := c.Update(ctx, config.Version, exe, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return err
	}
	if !res.Updated {
		fmt.Printf("Установлена последняя версия: %s\n", config.Version)
		return nil
	}
	fmt.Printf("Обновлено до %s: %s\n", res.Version, res.Path)
	if _, err := exec.LookPath("systemctl"); err == nil {
		out, err := exec.Command("systemctl", "restart", "nori").CombinedOutput()
		if err != nil {
			fmt.Printf("Перезапустите службу вручную: systemctl restart nori (%v: %s)\n", err, strings.TrimSpace(string(out)))
			return nil
		}
		fmt.Println("Служба nori перезапущена.")
	} else {
		fmt.Println("Перезапустите nori serve вручную.")
	}
	return nil
}

func readBackupPassword(prompt string) (string, error) {
	if pw := os.Getenv("NORI_BACKUP_PASSWORD"); pw != "" {
		return pw, nil
	}
	fmt.Print(prompt)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		return "", errors.New("пароль не введён")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func runBackup(args []string) error {
	if len(args) < 1 || strings.TrimSpace(args[0]) == "" {
		return errors.New("использование: nori backup <файл> (пароль: NORI_BACKUP_PASSWORD или запрос в терминале)")
	}
	pw, err := readBackupPassword("Пароль шифрования (мин. 8 символов): ")
	if err != nil {
		return err
	}
	if os.Getenv("NORI_BACKUP_PASSWORD") == "" {
		again, err := readBackupPassword("Повторите пароль: ")
		if err != nil {
			return err
		}
		if again != pw {
			return errors.New("пароли не совпадают")
		}
	}
	p := panel.New(nil, config.BinDir(), config.Dir(), config.LogDir())
	data, err := p.CreateBackup(pw)
	if err != nil {
		return err
	}
	if err := os.WriteFile(args[0], data, 0o600); err != nil {
		return err
	}
	fmt.Printf("Резервная копия сохранена: %s (%d байт)\n", args[0], len(data))
	return nil
}

func runRestore(args []string) error {
	if len(args) < 1 || strings.TrimSpace(args[0]) == "" {
		return errors.New("использование: nori restore <файл> (сначала остановите службу: systemctl stop nori)")
	}
	pw, err := readBackupPassword("Пароль резервной копии: ")
	if err != nil {
		return err
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	if err := backup.Restore(data, pw, config.Dir()); err != nil {
		return err
	}
	fmt.Printf("Резервная копия восстановлена в %s. Запустите службу: systemctl start nori\n", config.Dir())
	return nil
}

func defaultRootSSHFile(name string) string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".ssh", name)
	}
	return filepath.Join("/root/.ssh", name)
}

func runRelay(args []string) error {
	fs := flag.NewFlagSet("relay", flag.ContinueOnError)
	target := fs.String("target", "", "exit server host for direct mode (IP or domain)")
	portsStr := fs.String("ports", "", "comma-separated ports to forward (TCP+UDP)")
	listen := fs.String("listen", "0.0.0.0", "listen address")
	sshTarget := fs.String("ssh", "", "forward through SSH tunnel: user@exit-host[:port]")
	sshKey := fs.String("ssh-key", "", "SSH private key for --ssh")
	sshKnownHosts := fs.String("ssh-known-hosts", defaultRootSSHFile("known_hosts"), "SSH known_hosts file for --ssh")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*portsStr) == "" || (strings.TrimSpace(*target) == "" && strings.TrimSpace(*sshTarget) == "") {
		return errors.New("использование: nori relay --target <vps-host> --ports 8443,2053,9443 | --ssh user@host[:port] [--ssh-key file] --ports ...")
	}
	var ports []int
	for _, part := range strings.Split(*portsStr, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("некорректный порт %q", part)
		}
		ports = append(ports, p)
	}
	opts := relay.Options{ListenHost: *listen, TargetHost: *target, Ports: ports}
	mode := "direct → " + *target
	if strings.TrimSpace(*sshTarget) != "" {
		user, host, port, err := parseSSHTarget(*sshTarget)
		if err != nil {
			return err
		}
		opts.SSH = &relay.SSHConfig{
			User: user, Host: host, Port: port, KeyPath: *sshKey,
			Password: os.Getenv("NORI_RELAY_SSH_PASSWORD"), KnownHostsPath: *sshKnownHosts,
			AgentAddr: relay.DefaultAgentAddr,
		}
		mode = fmt.Sprintf("SSH %s@%s:%d", user, host, port)
	}
	r, err := relay.Start(opts)
	if err != nil {
		return err
	}
	defer r.Close()
	fmt.Printf("NoriPanel relay: TCP+UDP ports %s (%s)\n", *portsStr, mode)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return nil
}

func runRelayAgent(args []string) error {
	fs := flag.NewFlagSet("relay-agent", flag.ContinueOnError)
	listen := fs.String("listen", relay.DefaultAgentAddr, "localhost listen address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	agent, err := relay.StartAgent(*listen)
	if err != nil {
		return err
	}
	defer agent.Close()
	fmt.Printf("NoriPanel relay-agent: UDP-over-SSH on %s\n", *listen)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return nil
}

func parseSSHTarget(target string) (user, host string, port int, err error) {
	user = panel.DefaultSSHUser
	port = panel.DefaultSSHPort
	if i := strings.Index(target, "@"); i >= 0 {
		user = target[:i]
		target = target[i+1:]
	}
	if strings.TrimSpace(user) == "" {
		return "", "", 0, errors.New("пустое имя пользователя SSH")
	}
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "", 0, errors.New("укажите адрес Exit-узла")
	}
	if h, p, splitErr := net.SplitHostPort(target); splitErr == nil {
		host = h
		port, err = strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return "", "", 0, errors.New("некорректный порт SSH")
		}
	} else {
		host = target
	}
	if host == "" || strings.ContainsAny(host, " \t\r\n/") {
		return "", "", 0, errors.New("некорректный адрес Exit-узла")
	}
	return user, host, port, nil
}

func runSSH(args []string) error {
	action := "status"
	if len(args) > 0 && args[0] != "" {
		action = args[0]
	}
	d, p, err := openPanel()
	if err != nil {
		return err
	}
	defer d.Close()
	switch action {
	case "status":
		v := p.SSH()
		state := "выключен"
		if v.Enabled {
			state = "включён"
		}
		mode := "fallback (прямое соединение, пока туннель недоступен)"
		if v.Mode == panel.SSHModeStrict {
			mode = "strict (только через Exit)"
		}
		fmt.Printf("SSH-каскад: %s\n", state)
		fmt.Printf("Exit: %s@%s:%d\nРежим: %s\nЛокальный SOCKS5: %s\n", v.User, v.Host, v.Port, mode, v.LocalAddr)
		if v.PublicKey != "" {
			fmt.Printf("Публичный ключ (добавьте в ~/.ssh/authorized_keys на Exit):\n%s\n", v.PublicKey)
		}
		fmt.Printf("Отпечаток ключа: %s\n", v.Fingerprint)
		fmt.Println("Живой статус туннеля отображается в веб-панели (карточка «SSH-каскад»).")
	case "key":
		v := p.SSH()
		fmt.Print(v.PublicKey)
		fmt.Printf("\nОтпечаток: %s\n", v.Fingerprint)
	case "enable":
		fs := flag.NewFlagSet("ssh enable", flag.ContinueOnError)
		mode := fs.String("mode", panel.SSHModeFallback, "fallback|strict")
		local := fs.String("local", panel.DefaultSSHLocalAddr, "local SOCKS5 listen address")
		if len(args) < 2 {
			return errors.New("использование: nori ssh enable <user@host[:port]> [--mode fallback|strict] [--local 127.0.0.1:10808]")
		}
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		user, host, port, err := parseSSHTarget(fs.Arg(0))
		if err != nil {
			return err
		}
		in := panel.SSHInput{Enabled: true, Host: host, Port: port, User: user, Mode: *mode, LocalAddr: *local}
		if err := p.SaveSSHConfig(in); err != nil {
			return err
		}
		v := p.SSH()
		fmt.Printf("SSH-каскад сохранён: %s@%s:%d, режим %s, SOCKS5 %s\n", user, host, port, *mode, *local)
		fmt.Printf("Добавьте публичный ключ на Exit (~/.ssh/authorized_keys):\n%s\n", v.PublicKey)
		fmt.Println("Затем перезапустите `nori serve`.")
	case "disable":
		cur := p.SSH()
		in := panel.SSHInput{Enabled: false, Host: cur.Host, Port: cur.Port, User: cur.User, Mode: cur.Mode, LocalAddr: cur.LocalAddr}
		if err := p.SaveSSHConfig(in); err != nil {
			return err
		}
		fmt.Println("SSH-каскад выключен. Перезапустите `nori serve`.")
	default:
		return errors.New("использование: nori ssh [status|key|enable <user@host[:port]> [--mode fallback|strict] [--local адрес]|disable]")
	}
	return nil
}

func runInbound(args []string) error {
	action := "list"
	if len(args) > 0 && args[0] != "" {
		action = args[0]
	}
	d, p, err := openPanel()
	if err != nil {
		return err
	}
	defer d.Close()
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	switch action {
	case "list":
		list, err := p.ListInbounds()
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Println("Инбаундов нет.")
		}
		for _, ib := range list {
			extra := ib.SNI
			if ib.Domain != "" {
				extra = ib.Domain
			}
			if ib.Method != "" {
				extra = ib.Method
			}
			fmt.Printf("%d  %s  %s  :%d  enabled=%v  %s\n", ib.ID, ib.Name, ib.Protocol, ib.Port, ib.Enabled, extra)
		}
	case "add":
		fs := flag.NewFlagSet("inbound add", flag.ContinueOnError)
		name := fs.String("name", "", "inbound name")
		protocol := fs.String("protocol", xray.ProtocolVLESSReality, "protocol")
		port := fs.Int("port", 0, "listen port")
		sni := fs.String("sni", "", "REALITY SNI")
		dest := fs.String("dest", "", "REALITY target host:port")
		path := fs.String("path", "", "WS/XHTTP path")
		domain := fs.String("domain", "", "domain for WS+TLS")
		method := fs.String("method", "", "Shadowsocks 2022 method")
		flow := fs.String("flow", "", "VLESS flow")
		transport := fs.String("transport", "", "mieru transport: both|tcp|udp")
		address := fs.String("address", "", "AmneziaWG server CIDR (default: auto 10.66.X.1/24)")
		if len(args) < 2 {
			return errors.New("использование: nori inbound add --name <имя> --protocol <протокол> --port <порт> [--sni ..] [--dest ..] [--path ..] [--domain ..] [--method ..] [--transport ..] [--address ..]")
		}
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		in := panel.InboundInput{
			Name: *name, Protocol: *protocol, Port: *port, Transport: *transport, Address: *address,
			InboundOptions: xray.InboundOptions{SNI: *sni, Dest: *dest, Path: *path, Domain: *domain, Method: *method, Flow: *flow},
		}
		ib, err := p.CreateInbound(ctx, in)
		if err != nil {
			return err
		}
		fmt.Printf("Инбаунд #%d %s (%s) создан на порту %d.\n", ib.ID, ib.Name, ib.Protocol, ib.Port)
	case "remove", "enable", "disable":
		if len(args) < 2 {
			return fmt.Errorf("использование: nori inbound %s <id>", action)
		}
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return errors.New("некорректный идентификатор")
		}
		if action == "remove" {
			if err := p.DeleteInbound(ctx, id); err != nil {
				return err
			}
			fmt.Println("Инбаунд удалён.")
			return nil
		}
		enabled := action == "enable"
		if _, err := p.UpdateInbound(ctx, id, panel.InboundUpdate{Enabled: &enabled}); err != nil {
			return err
		}
		fmt.Printf("Инбаунд #%d: enabled=%v\n", id, enabled)
	default:
		return errors.New("использование: nori inbound [list|add ...|remove <id>|enable <id>|disable <id>]")
	}
	return nil
}

func runUser(args []string) error {
	action := "list"
	if len(args) > 0 && args[0] != "" {
		action = args[0]
	}
	d, p, err := openPanel()
	if err != nil {
		return err
	}
	defer d.Close()
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	switch action {
	case "list":
		list, err := p.ListUsers()
		if err != nil {
			return err
		}
		if len(list) == 0 {
			fmt.Println("Пользователей нет.")
		}
		for _, u := range list {
			limit := "без лимита"
			if u.TrafficLimit > 0 {
				limit = fmt.Sprintf("%.2f / %.2f ГиБ", float64(u.TrafficUsed)/(1<<30), float64(u.TrafficLimit)/(1<<30))
			}
			expire := "бессрочно"
			if u.ExpireAt != nil {
				expire = "до " + u.ExpireAt.Format("2006-01-02")
			}
			fmt.Printf("%d  %s  enabled=%v active=%v  %s  %s\n", u.ID, u.Name, u.Enabled, u.Active, limit, expire)
		}
	case "add":
		fs := flag.NewFlagSet("user add", flag.ContinueOnError)
		limitGB := fs.Float64("limit-gb", 0, "traffic limit in GiB (0 = unlimited)")
		expireDays := fs.Int("expire-days", 0, "expire after N days (0 = never)")
		if len(args) < 2 {
			return errors.New("использование: nori user add <имя> [--limit-gb N] [--expire-days N]")
		}
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		name := fs.Arg(0)
		in := panel.UserInput{Name: name, TrafficLimit: int64(*limitGB * (1 << 30))}
		if *expireDays > 0 {
			t := time.Now().Add(time.Duration(*expireDays) * 24 * time.Hour)
			in.ExpireAt = &t
		}
		u, err := p.CreateUser(ctx, in)
		if err != nil {
			return err
		}
		fmt.Printf("Пользователь #%d %s создан (active=%v).\n", u.ID, u.Name, u.Active)
	case "remove", "enable", "disable":
		if len(args) < 2 {
			return fmt.Errorf("использование: nori user %s <id>", action)
		}
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return errors.New("некорректный идентификатор")
		}
		if action == "remove" {
			if err := p.DeleteUser(ctx, id); err != nil {
				return err
			}
			fmt.Println("Пользователь удалён.")
			return nil
		}
		enabled := action == "enable"
		if _, err := p.UpdateUser(ctx, id, panel.UserUpdate{Enabled: &enabled}); err != nil {
			return err
		}
		fmt.Printf("Пользователь #%d: enabled=%v\n", id, enabled)
	default:
		return errors.New("использование: nori user [list|add <имя> [--limit-gb N] [--expire-days N]|remove <id>|enable <id>|disable <id>]")
	}
	return nil
}

const menuText = `
NoriPanel — главное меню
  1) Статус
  2) Журнал (100 строк)
  3) Сбросить пароль администратора
  4) Сбросить 2FA администратора
  5) BBR: статус / включить / выключить
  6) Справка
  7) Запустить веб-сервер
  8) Ядра: list / install <имя> / apply
  9) Сертификаты: list / issue <домен> [email] / renew
 10) Инбаунды: список
 11) Пользователи: список
 12) HTTPS панели: status / enable <домен|IP> / disable
 13) SSH-каскад: status / key / enable <user@host[:port]> / disable
 14) Проверить обновления (nori update --check)
  0) Выход
`

func menu() {
	reader := bufio.NewReader(os.Stdin)
	prompt := func(label string) string {
		fmt.Print(label)
		line, _ := reader.ReadString('\n')
		return strings.TrimSpace(line)
	}
	report := func(err error) {
		if err != nil {
			fmt.Println("Ошибка:", err)
		}
	}
	for {
		fmt.Print(menuText)
		switch prompt("Выбор: ") {
		case "1":
			report(cmdStatus())
		case "2":
			report(cmdLog(nil))
		case "3":
			name := prompt("Логин администратора [admin]: ")
			if name == "" {
				name = "admin"
			}
			password := prompt("Новый пароль (пусто — сгенерировать): ")
			report(runResetPassword([]string{name, password}))
		case "4":
			name := prompt("Логин администратора [admin]: ")
			if name == "" {
				name = "admin"
			}
			report(runReset2FA([]string{name}))
		case "5":
			action := prompt("Действие [status/enable/disable]: ")
			if action == "" {
				action = "status"
			}
			report(runBBR([]string{action}))
		case "6":
			printHelp()
		case "7":
			report(cmdServe(nil))
		case "8":
			line := prompt("Команда core [list/install xray/apply]: ")
			report(runCore(strings.Fields(line)))
		case "9":
			line := prompt("Команда cert [list/issue <домен> [email]/renew]: ")
			report(runCert(strings.Fields(line)))
		case "10":
			report(runInbound([]string{"list"}))
		case "11":
			report(runUser([]string{"list"}))
		case "12":
			line := prompt("Команда https [status/enable <домен|IP>/disable]: ")
			report(runHTTPS(strings.Fields(line)))
		case "13":
			line := prompt("Команда ssh [status/key/enable <user@host[:port]>/disable]: ")
			report(runSSH(strings.Fields(line)))
		case "14":
			report(runUpdate([]string{"--check"}))
		case "0", "q", "exit":
			return
		default:
			fmt.Println("Неизвестный пункт.")
		}
		fmt.Println()
	}
}
