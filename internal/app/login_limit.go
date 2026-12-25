package app

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/rochael/RocNav/internal/service"
)

func (a *App) protectLogin() gin.HandlerFunc {
	return func(c *gin.Context) {
		// ClientIP only accepts forwarded addresses from explicitly trusted proxies.
		if wait := a.rateStore.reserve("login:ip:"+c.ClientIP(), 30, time.Minute, 0); wait > 0 {
			rejectRateLimited(c, wait)
			return
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 8<<10)
		var req service.LoginRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "invalid payload"})
			return
		}

		account := "login:account:" + strings.TrimSpace(strings.ToLower(req.Email))
		if wait := a.rateStore.reserve(account, 5, 15*time.Minute, 15*time.Minute); wait > 0 {
			rejectRateLimited(c, wait)
			return
		}
		c.Set("loginRequest", &req)
		c.Next()
		if c.Writer.Status() == http.StatusOK {
			a.rateStore.reset(account)
		}
	}
}

func rejectRateLimited(c *gin.Context, wait time.Duration) {
	seconds := (wait + time.Second - 1) / time.Second
	c.Header("Retry-After", strconv.Itoa(int(seconds)))
	c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "too many attempts"})
}
