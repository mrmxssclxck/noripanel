package api

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"nori/internal/auth"
	"nori/internal/config"
	"nori/internal/models"
	"nori/internal/panel"
	"nori/internal/sys"
	"nori/web"
)

const sessionCookie = "nori_session"

type Server struct {
	auth      *auth.Service
	panel     *panel.Service
	db        *sql.DB
	started   time.Time
	limiter   *failureLimiter
	panelBase string // secret admin panel base path, e.g. /panel/<slug>
}

func New(d *sql.DB, a *auth.Service, p *panel.Service) *gin.Engine {
	panelBase := "/panel/" + p.PanelSlug()
	s := &Server{auth: a, panel: p, db: d, started: time.Now(), limiter: newFailureLimiter(10, 5*time.Minute, time.Now), panelBase: panelBase}

	r := gin.New()
	// Never trust X-Forwarded-For from clients: otherwise the login/2FA rate limiter can be bypassed.
	_ = r.SetTrustedProxies(nil)
	r.Use(gin.Recovery())
	r.Use(securityMiddleware(panelBase))

	r.GET("/webrtc-guard.js", func(c *gin.Context) {
		c.Header("Cache-Control", "public, max-age=86400")
		c.Data(http.StatusOK, "application/javascript; charset=utf-8", web.WebRTCGuard)
	})
	api := r.Group(panelBase + "/api")
	api.GET("/health", s.health)
	api.POST("/auth/login", s.login)
	api.POST("/auth/2fa", s.twoFactor)
	api.POST("/auth/logout", s.logout)
	api.POST("/auth/change-password", s.changePassword)
	api.GET("/auth/me", s.requireAuth(auth.PurposeSession), s.me)
	api.POST("/auth/totp/setup", s.requireAuth(auth.PurposeSession), s.totpSetup)
	api.POST("/auth/totp/enable", s.requireAuth(auth.PurposeSession), s.totpEnable)
	api.POST("/auth/totp/disable", s.requireAuth(auth.PurposeSession), s.totpDisable)
	api.GET("/status", s.requireAuth(auth.PurposeSession), s.status)
	r.GET("/sub/:token", s.subscription)

	authed := api.Group("", s.requireAuth(auth.PurposeSession))
	authed.GET("/cores", s.listCores)
	authed.POST("/cores/:name/install", s.installCore)
	authed.POST("/cores/:name/rollback", s.rollbackCore)
	authed.GET("/cores/:name/versions", s.coreVersions)
	authed.GET("/cores/:name/log", s.coreLog)
	authed.POST("/xray/apply", s.applyXray)
	authed.GET("/inbounds", s.listInbounds)
	authed.POST("/inbounds", s.createInbound)
	authed.PATCH("/inbounds/:id", s.updateInbound)
	authed.DELETE("/inbounds/:id", s.deleteInbound)
	authed.GET("/users", s.listUsers)
	authed.POST("/users", s.createUser)
	authed.PATCH("/users/:id", s.updateUser)
	authed.DELETE("/users/:id", s.deleteUser)
	authed.GET("/users/:id/links", s.userLinks)
	authed.GET("/users/:id/config/:node_id", s.downloadUserConfig)
	authed.POST("/users/:id/reset-traffic", s.resetUserTraffic)
	authed.GET("/settings/subscription", s.getSubSettings)
	authed.PUT("/settings/subscription", s.putSubSettings)
	authed.GET("/settings/cascade", s.getCascadeSettings)
	authed.PUT("/settings/cascade", s.putCascadeSettings)
	authed.GET("/cascade/status", s.cascadeStatus)
	authed.POST("/settings/cascade/provision", s.provisionCascade)
	authed.GET("/settings/routing", s.getRoutingSettings)
	authed.PUT("/settings/routing", s.putRoutingSettings)
	authed.GET("/settings/stub", s.getStubSettings)
	authed.PUT("/settings/stub", s.putStubSettings)
	authed.GET("/settings/telegram", s.getTelegramSettings)
	authed.PUT("/settings/telegram", s.putTelegramSettings)
	authed.POST("/settings/telegram/test", s.testTelegram)
	authed.POST("/backup", s.createBackup)
	authed.GET("/update", s.checkUpdate)
	authed.POST("/update", s.applyUpdate)
	authed.GET("/system", s.systemMetrics)
	authed.GET("/checks", s.listChecks)
	authed.POST("/checks/run", s.runChecks)
	authed.DELETE("/checks", s.clearChecks)
	authed.GET("/groups", s.listGroups)
	authed.POST("/groups", s.createGroup)
	authed.DELETE("/groups/:id", s.deleteGroup)
	authed.GET("/certs", s.listCerts)
	authed.POST("/certs", s.issueCert)
	authed.DELETE("/certs/:id", s.deleteCert)
	authed.POST("/certs/renew", s.renewCerts)
	authed.GET("/https", s.getPanelHTTPS)
	authed.POST("/https", s.setPanelHTTPS)
	authed.DELETE("/https", s.disablePanelHTTPS)

	s.serveStatic(r, panelBase)
	return r
}

const maxAPIBody = 1 << 20

// securityMiddleware adds hardening headers, caps JSON request bodies, disables API caching,
// and blocks cross-origin state-changing requests (CSRF defense in depth alongside SameSite=Lax).
func securityMiddleware(panelBase string) gin.HandlerFunc {
	apiBase := panelBase + "/api"
	return func(c *gin.Context) {
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "same-origin")
		c.Header("Permissions-Policy", "camera=(), microphone=(), display-capture=(), geolocation=(), usb=()")
		c.Header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; font-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		if c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https") {
			c.Header("Strict-Transport-Security", "max-age=31536000")
		}
		p := c.Request.URL.Path
		if p == apiBase || strings.HasPrefix(p, apiBase+"/") || strings.HasPrefix(p, "/sub/") {
			c.Header("Cache-Control", "no-store")
		}
		if p == apiBase || strings.HasPrefix(p, apiBase+"/") {
			if c.Request.ContentLength > maxAPIBody {
				c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{"error": "слишком большой запрос"})
				return
			}
			if c.Request.Body != nil {
				c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxAPIBody)
			}
		}
		switch c.Request.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			if strings.EqualFold(c.GetHeader("Sec-Fetch-Site"), "cross-site") {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "cross-site request blocked"})
				return
			}
			if origin := c.GetHeader("Origin"); origin != "" {
				u, err := url.Parse(origin)
				if origin == "null" || err != nil || u.Host == "" || !strings.EqualFold(u.Host, c.Request.Host) {
					c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "cross-origin request blocked"})
					return
				}
			}
		}
		c.Next()
	}
}

type userView struct {
	Username           string `json:"username"`
	TOTPEnabled        bool   `json:"totp_enabled"`
	MustChangePassword bool   `json:"must_change_password"`
}

func viewOf(a *models.Admin) userView {
	return userView{Username: a.Username, TOTPEnabled: a.TOTPEnabled, MustChangePassword: a.MustChangePassword}
}

func (s *Server) tokenFrom(c *gin.Context) string {
	if h := c.GetHeader("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	}
	if ck, err := c.Cookie(sessionCookie); err == nil {
		return ck
	}
	return ""
}

func (s *Server) requireAuth(purpose string) gin.HandlerFunc {
	return func(c *gin.Context) {
		a, _, err := s.auth.AdminFromToken(s.tokenFrom(c), purpose)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "требуется вход"})
			return
		}
		c.Set("admin", a)
		c.Next()
	}
}

func currentAdmin(c *gin.Context) *models.Admin {
	a, _ := c.MustGet("admin").(*models.Admin)
	return a
}

func badRequest(c *gin.Context, msg string) {
	c.JSON(http.StatusBadRequest, gin.H{"error": msg})
}

func serverError(c *gin.Context) {
	c.JSON(http.StatusInternalServerError, gin.H{"error": "внутренняя ошибка сервера"})
}

func (s *Server) health(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"ok": true, "version": config.Version})
}

func (s *Server) login(c *gin.Context) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, "неверный запрос")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	key := "login:" + c.ClientIP()
	if s.limiter.blocked(key) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "слишком много попыток, попробуйте позже"})
		return
	}
	a, err := s.auth.Authenticate(req.Username, req.Password)
	if err != nil {
		if errors.Is(err, auth.ErrInvalidCredentials) {
			s.limiter.fail(key)
			c.JSON(http.StatusUnauthorized, gin.H{"error": "неверный логин или пароль"})
			return
		}
		serverError(c)
		return
	}
	s.limiter.reset(key)
	s.panel.Notify(fmt.Sprintf("Вход в панель: %s (IP %s)", a.Username, c.ClientIP()))
	switch {
	case a.MustChangePassword:
		s.issueTemp(c, a, auth.PurposePasswordChange, auth.PasswordTTL, "change_password")
	case a.TOTPEnabled:
		s.issueTemp(c, a, auth.PurposeTwoFactor, auth.TwoFactorTTL, "2fa")
	default:
		s.issueSession(c, a)
	}
}

func (s *Server) issueTemp(c *gin.Context, a *models.Admin, purpose string, ttl time.Duration, next string) {
	tok, _, err := s.auth.IssueToken(a, purpose, ttl)
	if err != nil {
		serverError(c)
		return
	}
	c.JSON(http.StatusOK, gin.H{"next": next, "token": tok})
}

func (s *Server) issueSession(c *gin.Context, a *models.Admin) {
	tok, exp, err := s.auth.IssueToken(a, auth.PurposeSession, auth.SessionTTL)
	if err != nil {
		serverError(c)
		return
	}
	secure := c.Request.TLS != nil || c.GetHeader("X-Forwarded-Proto") == "https"
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     sessionCookie,
		Value:    tok,
		Path:     s.panelBase,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		Expires:  exp,
		MaxAge:   int(time.Until(exp).Seconds()),
	})
	c.JSON(http.StatusOK, gin.H{"next": "done", "user": viewOf(a)})
}

func (s *Server) twoFactor(c *gin.Context) {
	var req struct {
		Token string `json:"token"`
		Code  string `json:"code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, "неверный запрос")
		return
	}
	a, _, err := s.auth.AdminFromToken(req.Token, auth.PurposeTwoFactor)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "сессия входа истекла, войдите снова"})
		return
	}
	key := "2fa:" + a.Username + ":" + c.ClientIP()
	if s.limiter.blocked(key) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "слишком много попыток, попробуйте позже"})
		return
	}
	if err := s.auth.VerifySecondFactor(a.ID, req.Code); err != nil {
		if errors.Is(err, auth.ErrInvalidCode) {
			s.limiter.fail(key)
			c.JSON(http.StatusUnauthorized, gin.H{"error": "неверный код"})
			return
		}
		serverError(c)
		return
	}
	s.limiter.reset(key)
	a, err = s.auth.AdminByID(a.ID)
	if err != nil {
		serverError(c)
		return
	}
	s.issueSession(c, a)
}

func (s *Server) changePassword(c *gin.Context) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, "неверный запрос")
		return
	}
	a, _, err := s.auth.AdminFromToken(s.tokenFrom(c), auth.PurposeSession, auth.PurposePasswordChange)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "требуется вход"})
		return
	}
	key := "pwd:" + strconv.FormatInt(a.ID, 10) + ":" + c.ClientIP()
	if s.limiter.blocked(key) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "слишком много попыток, попробуйте позже"})
		return
	}
	updated, err := s.auth.ChangePassword(a.ID, req.CurrentPassword, req.NewPassword)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrWeakPassword), errors.Is(err, auth.ErrSamePassword):
			s.limiter.reset(key)
			badRequest(c, err.Error())
		case errors.Is(err, auth.ErrPasswordMismatch):
			s.limiter.fail(key)
			badRequest(c, "текущий пароль неверен")
		default:
			serverError(c)
		}
		return
	}
	s.limiter.reset(key)
	if updated.TOTPEnabled {
		s.issueTemp(c, updated, auth.PurposeTwoFactor, auth.TwoFactorTTL, "2fa")
		return
	}
	s.issueSession(c, updated)
}

func (s *Server) me(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{"user": viewOf(currentAdmin(c))})
}

func (s *Server) logout(c *gin.Context) {
	// Revoke the session token server-side so a copied cookie cannot be replayed after logout.
	if a, _, err := s.auth.AdminFromToken(s.tokenFrom(c), auth.PurposeSession); err == nil {
		_ = s.auth.RevokeSessions(a.ID)
	}
	secure := c.Request.TLS != nil || c.GetHeader("X-Forwarded-Proto") == "https"
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     s.panelBase,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		MaxAge:   -1,
	})
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) totpSetup(c *gin.Context) {
	url, qr, err := s.auth.SetupTOTP(currentAdmin(c).ID)
	if err != nil {
		if errors.Is(err, auth.ErrTOTPAlreadyEnabled) {
			c.JSON(http.StatusConflict, gin.H{"error": "2FA уже включена"})
			return
		}
		serverError(c)
		return
	}
	c.JSON(http.StatusOK, gin.H{"otpauth_url": url, "qr": qr})
}

func (s *Server) totpEnable(c *gin.Context) {
	var req struct {
		Code string `json:"code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, "неверный запрос")
		return
	}
	admin := currentAdmin(c)
	key := "totp-enable:" + strconv.FormatInt(admin.ID, 10) + ":" + c.ClientIP()
	if s.limiter.blocked(key) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "слишком много попыток, попробуйте позже"})
		return
	}
	codes, err := s.auth.EnableTOTP(admin.ID, req.Code)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrInvalidCode):
			s.limiter.fail(key)
			badRequest(c, "неверный код")
		case errors.Is(err, auth.ErrTOTPAlreadyEnabled):
			c.JSON(http.StatusConflict, gin.H{"error": "2FA уже включена"})
		case errors.Is(err, auth.ErrTOTPNotSetup):
			badRequest(c, "сначала запустите настройку 2FA")
		default:
			serverError(c)
		}
		return
	}
	s.limiter.reset(key)
	c.JSON(http.StatusOK, gin.H{"backup_codes": codes})
}

func (s *Server) totpDisable(c *gin.Context) {
	var req struct {
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		badRequest(c, "неверный запрос")
		return
	}
	admin := currentAdmin(c)
	key := "totp-disable:" + strconv.FormatInt(admin.ID, 10) + ":" + c.ClientIP()
	if s.limiter.blocked(key) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "слишком много попыток, попробуйте позже"})
		return
	}
	if err := s.auth.DisableTOTP(admin.ID, req.Password); err != nil {
		if errors.Is(err, auth.ErrPasswordMismatch) {
			s.limiter.fail(key)
			badRequest(c, "неверный пароль")
			return
		}
		serverError(c)
		return
	}
	s.limiter.reset(key)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) status(c *gin.Context) {
	host, _ := os.Hostname()
	var users int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&users)
	var trafficTotal uint64
	_ = s.db.QueryRow(`SELECT COALESCE(SUM(traffic_used), 0) FROM users`).Scan(&trafficTotal)
	httpsDomain, _, _, _ := s.panel.PanelTLS()
	c.JSON(http.StatusOK, gin.H{
		"panel_https":    gin.H{"enabled": httpsDomain != "", "domain": httpsDomain},
		"version":        config.Version,
		"hostname":       host,
		"os":             runtime.GOOS + "/" + runtime.GOARCH,
		"uptime_seconds": int64(time.Since(s.started).Seconds()),
		"users":          users,
		"traffic_total":  trafficTotal,
		"service":        sys.ServiceStatus(),
		"xray":           s.panel.XrayStatus(),
	})
}

func injectWebRTCGuard(html string) []byte {
	const tag = `<script src="/webrtc-guard.js"></script>`
	lower := strings.ToLower(html)
	if idx := strings.Index(lower, "<head"); idx != -1 {
		if end := strings.IndexByte(html[idx:], '>'); end != -1 {
			pos := idx + end + 1
			return []byte(html[:pos] + tag + html[pos:])
		}
	}
	return []byte(tag + html)
}

func (s *Server) serveStatic(r *gin.Engine, panelBase string) {
	dist, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		panic(err)
	}
	files := http.FileServer(http.FS(dist))
	serveIndex := func(c *gin.Context) {
		index, err := fs.ReadFile(dist, "index.html")
		if err != nil {
			serverError(c)
			return
		}
		c.Header("Cache-Control", "no-store")
		c.Data(http.StatusOK, "text/html; charset=utf-8", index)
	}
	// The admin SPA lives only under /panel/<secret>/ so the root domain can serve a decoy site.
	r.GET(panelBase, func(c *gin.Context) {
		c.Redirect(http.StatusMovedPermanently, panelBase+"/")
	})
	r.GET(panelBase+"/", serveIndex)
	r.NoRoute(func(c *gin.Context) {
		p := c.Request.URL.Path
		// Hide even the existence of the old API and wrong panel paths.
		if p == "/api" || strings.HasPrefix(p, "/api/") {
			c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}
		if strings.HasPrefix(p, panelBase+"/") {
			rel := strings.TrimPrefix(p, panelBase+"/")
			clean := path.Clean(rel)
			if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
				http.NotFound(c.Writer, c.Request)
				return
			}
			f, err := dist.Open(clean)
			if err != nil {
				http.NotFound(c.Writer, c.Request)
				return
			}
			st, statErr := f.Stat()
			f.Close()
			if statErr != nil || st.IsDir() {
				http.NotFound(c.Writer, c.Request)
				return
			}
			if strings.HasPrefix(clean, "assets/") {
				c.Header("Cache-Control", "public, max-age=31536000, immutable")
			}
			req := c.Request.Clone(c.Request.Context())
			req.URL.Path = "/" + clean
			files.ServeHTTP(c.Writer, req)
			return
		}
		if p == "/panel" || strings.HasPrefix(p, "/panel/") {
			http.NotFound(c.Writer, c.Request)
			return
		}
		// Root domain behaves like a plain static website.
		if c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead {
			c.Header("Cache-Control", "no-store")
			c.Data(http.StatusOK, "text/html; charset=utf-8", injectWebRTCGuard(s.panel.StubHTML()))
			return
		}
		http.NotFound(c.Writer, c.Request)
	})
}
