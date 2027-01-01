package api

import (
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"nori/internal/cores"
	"nori/internal/panel"
	"nori/internal/sub"
	"nori/internal/sys"
)

func requestHostOnly(c *gin.Context) string {
	h := c.Request.Host
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		return strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	}
	return h
}

func requestOrigin(c *gin.Context) string {
	scheme := "http"
	if c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + c.Request.Host
}

func (s *Server) subscription(c *gin.Context) {
	token := strings.TrimSpace(c.Param("token"))
	format := strings.ToLower(strings.TrimSpace(c.Query("format")))
	if format == "" {
		format = sub.DetectFormat(c.GetHeader("User-Agent"))
	}
	if !sub.ValidFormat(format) {
		c.String(http.StatusBadRequest, "unsupported format")
		return
	}
	res, user, err := s.panel.Subscription(token, format, requestHostOnly(c))
	if errors.Is(err, panel.ErrSubNotFound) {
		c.String(http.StatusNotFound, "subscription not found")
		return
	}
	if errors.Is(err, panel.ErrSubInactive) {
		if user != nil {
			c.Header("Subscription-Userinfo", sub.UserinfoHeader(*user))
		}
		c.String(http.StatusForbidden, "subscription is not active")
		return
	}
	if err != nil {
		c.String(http.StatusInternalServerError, "subscription error")
		return
	}
	c.Header("Subscription-Userinfo", sub.UserinfoHeader(*user))
	c.Header("Profile-Update-Interval", "12")
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, res.ContentType, res.Body)
}

func (s *Server) userLinks(c *gin.Context) {
	id, ok := pathID(c)
	if !ok {
		return
	}
	view, err := s.panel.UserLinks(id, requestHostOnly(c), requestOrigin(c))
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, view)
}

func (s *Server) resetUserTraffic(c *gin.Context) {
	id, ok := pathID(c)
	if !ok {
		return
	}
	u, err := s.panel.ResetUserTraffic(c.Request.Context(), id)
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"user": u})
}

func (s *Server) listChecks(c *gin.Context) {
	limit := 100
	if raw := c.Query("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	checks, err := s.panel.CheckHistory(limit)
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"checks": checks})
}

func (s *Server) runChecks(c *gin.Context) {
	checks, err := s.panel.RunChecks(c.Request.Context())
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"checks": checks})
}

func (s *Server) clearChecks(c *gin.Context) {
	if err := s.panel.ClearChecks(); err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) systemMetrics(c *gin.Context) {
	c.JSON(http.StatusOK, sys.CollectMetrics())
}

func (s *Server) listGroups(c *gin.Context) {
	groups, err := s.panel.ListGroups()
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"groups": groups})
}

func (s *Server) createGroup(c *gin.Context) {
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if !bindJSON(c, &req) {
		return
	}
	g, err := s.panel.CreateGroup(req.Name, req.Description)
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"group": g})
}

func (s *Server) deleteGroup(c *gin.Context) {
	id, ok := pathID(c)
	if !ok {
		return
	}
	if err := s.panel.DeleteGroup(id); err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) checkUpdate(c *gin.Context) {
	info, err := s.panel.CheckUpdate(c.Request.Context())
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, info)
}

func (s *Server) applyUpdate(c *gin.Context) {
	info, err := s.panel.ApplyUpdate(c.Request.Context())
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, info)
}

func (s *Server) getTelegramSettings(c *gin.Context) {
	c.JSON(http.StatusOK, s.panel.TelegramSettings())
}

func (s *Server) putTelegramSettings(c *gin.Context) {
	var cfg panel.TelegramConfig
	if !bindJSON(c, &cfg) {
		return
	}
	if err := s.panel.SaveTelegramSettings(cfg); err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, s.panel.TelegramSettings())
}

func (s *Server) testTelegram(c *gin.Context) {
	if err := s.panel.TelegramTest(c.Request.Context()); err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) createBackup(c *gin.Context) {
	var req struct {
		Password string `json:"password"`
	}
	if !bindJSON(c, &req) {
		return
	}
	data, err := s.panel.CreateBackup(req.Password)
	if err != nil {
		panelError(c, err)
		return
	}
	c.Header("Content-Disposition", `attachment; filename="noripanel-backup.nori"`)
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "application/octet-stream", data)
}

func (s *Server) getRoutingSettings(c *gin.Context) {
	c.JSON(http.StatusOK, s.panel.GetRoutingSettings())
}

func (s *Server) putRoutingSettings(c *gin.Context) {
	var req panel.RoutingSettings
	if !bindJSON(c, &req) {
		return
	}
	if err := s.panel.SaveRoutingSettings(c.Request.Context(), req); err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, s.panel.GetRoutingSettings())
}

func (s *Server) getStubSettings(c *gin.Context) {
	c.JSON(http.StatusOK, s.panel.GetStubSettings())
}

func (s *Server) putStubSettings(c *gin.Context) {
	var req struct {
		HTML string `json:"html"`
	}
	if !bindJSON(c, &req) {
		return
	}
	if err := s.panel.SaveStubHTML(req.HTML); err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, s.panel.GetStubSettings())
}

func (s *Server) getSubSettings(c *gin.Context) {
	c.JSON(http.StatusOK, s.panel.SubscriptionSettings())
}

func (s *Server) putSubSettings(c *gin.Context) {
	var req struct {
		ServerAddress string  `json:"server_address"`
		CountryCode   *string `json:"country_code"`
	}
	if !bindJSON(c, &req) {
		return
	}
	if err := s.panel.SaveSubscriptionSettings(req.ServerAddress); err != nil {
		panelError(c, err)
		return
	}
	if req.CountryCode != nil {
		if err := s.panel.SaveServerCountry(*req.CountryCode); err != nil {
			panelError(c, err)
			return
		}
	}
	c.JSON(http.StatusOK, s.panel.SubscriptionSettings())
}

func (s *Server) getCascadeSettings(c *gin.Context) {
	c.JSON(http.StatusOK, s.panel.CascadeSettings())
}

func (s *Server) cascadeStatus(c *gin.Context) {
	c.JSON(http.StatusOK, s.panel.CascadeStatus(c.Request.Context()))
}

func (s *Server) putCascadeSettings(c *gin.Context) {
	var req panel.CascadeInput
	if !bindJSON(c, &req) {
		return
	}
	if err := s.panel.SaveCascadeSettings(req); err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, s.panel.CascadeSettings())
}

func (s *Server) provisionCascade(c *gin.Context) {
	var req panel.CascadeInput
	if !bindJSON(c, &req) {
		return
	}
	if strings.TrimSpace(req.Password) == "" {
		badRequest(c, "укажите пароль SSH на RU-сервере")
		return
	}
	if err := s.panel.SaveCascadeSettings(req); err != nil {
		panelError(c, err)
		return
	}
	if err := s.panel.ProvisionCascade(c.Request.Context(), req.Password); err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, s.panel.CascadeSettings())
}

func (s *Server) getPanelHTTPS(c *gin.Context) {
	domain, _, _, err := s.panel.PanelTLS()
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"enabled": domain != "", "domain": domain})
}

func (s *Server) setPanelHTTPS(c *gin.Context) {
	var req struct {
		Domain string `json:"domain"`
	}
	if !bindJSON(c, &req) {
		return
	}
	if strings.TrimSpace(req.Domain) == "" {
		badRequest(c, "укажите домен или IP")
		return
	}
	if err := s.panel.SetPanelTLS(req.Domain); err != nil {
		panelError(c, err)
		return
	}
	domain, _, _, err := s.panel.PanelTLS()
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"enabled": domain != "", "domain": domain, "restart_required": true})
}

func (s *Server) disablePanelHTTPS(c *gin.Context) {
	if err := s.panel.SetPanelTLS(""); err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"enabled": false, "domain": ""})
}

func panelError(c *gin.Context, err error) {
	if errors.Is(err, panel.ErrNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "не найдено"})
		return
	}
	c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
}

func bindJSON(c *gin.Context, dst any) bool {
	if err := c.ShouldBindJSON(dst); err != nil {
		badRequest(c, "неверный запрос")
		return false
	}
	return true
}

func pathID(c *gin.Context) (int64, bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		badRequest(c, "некорректный идентификатор")
		return 0, false
	}
	return id, true
}

func (s *Server) listCores(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"cores": s.panel.ListCores()})
}

func (s *Server) installCore(c *gin.Context) {
	name := c.Param("name")
	var installed *cores.Installed
	var err error
	if version := strings.TrimSpace(c.Query("version")); version != "" {
		installed, err = s.panel.InstallCoreVersion(c.Request.Context(), name, version)
	} else {
		installed, err = s.panel.InstallCore(c.Request.Context(), name)
	}
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"installed": installed})
}

func (s *Server) rollbackCore(c *gin.Context) {
	installed, err := s.panel.RollbackCore(c.Request.Context(), c.Param("name"))
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"installed": installed})
}

func (s *Server) coreVersions(c *gin.Context) {
	versions, err := s.panel.CoreVersions(c.Request.Context(), c.Param("name"))
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"versions": versions})
}

func (s *Server) coreLog(c *gin.Context) {
	lines := 100
	if raw := c.Query("lines"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 || n > 2000 {
			badRequest(c, "lines должен быть числом от 1 до 2000")
			return
		}
		lines = n
	}
	out, err := s.panel.CoreLog(c.Param("name"), lines)
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"log": out})
}

func (s *Server) applyXray(c *gin.Context) {
	if err := s.panel.SyncXray(c.Request.Context()); err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"xray": s.panel.XrayStatus()})
}

func (s *Server) listInbounds(c *gin.Context) {
	list, err := s.panel.ListInbounds()
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"inbounds": list})
}

func (s *Server) createInbound(c *gin.Context) {
	var in panel.InboundInput
	if !bindJSON(c, &in) {
		return
	}
	ib, err := s.panel.CreateInbound(c.Request.Context(), in)
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"inbound": ib})
}

func (s *Server) updateInbound(c *gin.Context) {
	id, ok := pathID(c)
	if !ok {
		return
	}
	var upd panel.InboundUpdate
	if !bindJSON(c, &upd) {
		return
	}
	ib, err := s.panel.UpdateInbound(c.Request.Context(), id, upd)
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"inbound": ib})
}

func (s *Server) deleteInbound(c *gin.Context) {
	id, ok := pathID(c)
	if !ok {
		return
	}
	if err := s.panel.DeleteInbound(c.Request.Context(), id); err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) listUsers(c *gin.Context) {
	list, err := s.panel.ListUsers()
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"users": list})
}

func (s *Server) createUser(c *gin.Context) {
	var in panel.UserInput
	if !bindJSON(c, &in) {
		return
	}
	u, err := s.panel.CreateUser(c.Request.Context(), in)
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"user": u})
}

func (s *Server) updateUser(c *gin.Context) {
	id, ok := pathID(c)
	if !ok {
		return
	}
	var upd panel.UserUpdate
	if !bindJSON(c, &upd) {
		return
	}
	u, err := s.panel.UpdateUser(c.Request.Context(), id, upd)
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"user": u})
}

func (s *Server) downloadUserConfig(c *gin.Context) {
	id, ok := pathID(c)
	if !ok {
		return
	}
	nodeID, err := strconv.ParseInt(c.Param("node_id"), 10, 64)
	if err != nil || nodeID <= 0 {
		badRequest(c, "некорректный идентификатор узла")
		return
	}
	file, err := s.panel.UserConfigFile(id, nodeID, requestHostOnly(c), c.Query("format"))
	if err != nil {
		panelError(c, err)
		return
	}
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": file.Filename})
	if disposition == "" {
		disposition = fmt.Sprintf(`attachment; filename="%s"`, file.Filename)
	}
	c.Header("Cache-Control", "no-store")
	c.Header("Content-Disposition", disposition)
	c.Data(http.StatusOK, file.ContentType, file.Data)
}

func (s *Server) deleteUser(c *gin.Context) {
	id, ok := pathID(c)
	if !ok {
		return
	}
	if err := s.panel.DeleteUser(c.Request.Context(), id); err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) listCerts(c *gin.Context) {
	list, err := s.panel.ListCerts()
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"certs": list})
}

func (s *Server) issueCert(c *gin.Context) {
	var in panel.CertInput
	if !bindJSON(c, &in) {
		return
	}
	cert, err := s.panel.IssueCert(c.Request.Context(), in)
	if err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"cert": cert})
}

func (s *Server) deleteCert(c *gin.Context) {
	id, ok := pathID(c)
	if !ok {
		return
	}
	if err := s.panel.DeleteCert(id); err != nil {
		panelError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) renewCerts(c *gin.Context) {
	renewed, err := s.panel.RenewCerts(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error(), "renewed": renewed})
		return
	}
	c.JSON(http.StatusOK, gin.H{"renewed": renewed})
}
