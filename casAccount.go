package ssoapi

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mxschmitt/playwright-go"
)

// CasOptions 是一次 CAS 认证的参数。
type CasOptions struct {
	Service  string   // Service 是 CAS 的 service 参数，登录成功后 CAS 会带着 ticket 跳回该地址。
	Account  string   // Account 是学工号 / 账号；用 SourceID 换票时可以留空。
	Password string   // Password 是密码；用 SourceID 换票时可以留空。
	SourceID string   // SourceID 是已有的 SOURCEID_TGC，用于免密码换票。
	Passkey  KeyStore // PassKey 是通行密钥。
}

// CasResp 是一次 CAS 认证的结果。
type CasResp struct {
	Ticket    string   // Ticket 是 CAS 票据，一次性有效，与 Service 绑定。
	Session   string   // Session 是一次认证的会话 ID，会话期间内有效，与 Service 绑定。
	SourceID  string   // SourceID 是本次登录拿到的 SOURCEID_TGC，长期有效，与 Service 无关。
	Passkey   KeyStore // PassKey 是通行密钥，永久有效，与 Service 无关。
	Location  *url.URL // Location 是 CAS 认证后302重定向到的地址。
	Execution *string  // Execution 是 CAS flowExecutionKey，与 Session 绑定，因此亦与 Service 绑定。
}

// 通过 Playwright 启动真实浏览器进行认证，以绕过登录页风控。
// 使用 CasOption 中的 Account/Password，返回有效 SourceID/Ticket。
func casWithAccount(opt *CasOptions) (*CasResp, error) {
	logInfo("Start casWithAccount: Account = %s", opt.Account)
	resp := &CasResp{}

	session, err := newPwSession()
	if err != nil {
		logError("Failed to fetch ticket: %s", err)
		return nil, fmt.Errorf("Failed to fetch ticket: %w", err)
	}
	defer session.Close()
	page := session.page

	// 两个 channel 的发送端都跑在 playwright 的 dispatch goroutine 上，一旦阻塞就会连命令回复都无法投递，因此一律用非阻塞发送。
	ticketCh := watchTicket(page)
	respCh := watchSourceId(page)
	watchLog(page) // 添加日志

	stop := make(chan struct{})
	var once sync.Once
	closeDropResp := func() {
		logInfo("Playwright: Try to stop dropping cookies.")
		once.Do(func() {
			logInfo("Playwright: Stop to dropping cookies.")
			close(stop)
		}) // defer与手动关闭同时存在，这里保证仅关闭一次。
	}
	defer closeDropResp()
	logInfo("Playwright: Start dropping cookies.")
	go dropResps(respCh, stop) // 在提交登录表单前丢弃response防止cookie丢失。

	loginURL, err := loginPageURL(opt.Service)
	if err != nil {
		logError("Failed to build login page url: %s", err)
		return nil, fmt.Errorf("Failed to build login page url: %w", err)
	}
	logInfo("Use login URL: %s", loginURL)

	if _, err := page.Goto(loginURL, playwright.PageGotoOptions{
		WaitUntil: playwright.WaitUntilStateLoad,
		Timeout:   playwright.Float(30000),
	}); err != nil {
		logError("Failed to open login page: %s", err)
		return nil, fmt.Errorf("Failed to open login page: %w", err)
	}

	logInfo("Start filling login form.")
	if err := fillLoginForm(page, opt); err != nil {
		logError("Failed to autofill: %s", err)
		return nil, fmt.Errorf("Failed to autofill: %w", err)
	}

	// 停止丢弃cookie收集
	closeDropResp()

	logInfo("Start submiting login.")
	if err := submitLogin(page); err != nil {
		// 点击可能已生效但调用因导航报错，此处不终止流程，后续以 ticket/cookie 是否到手为准。
		logWarn("Failed to submit login, keep waiting: %s", err)
	}

	timeout := 15 * time.Second
	logDebug("Wait ticket or cookie within %s.", timeout)
	deadlineCh := time.After(timeout)

	var haveTicket, haveSourceID bool

waitLoop:
	for {
		select {
		case respWithCookie := <-respCh:
			logDebug("Playwright: Cookie channel get msg.")
			if sourceId, ok := sourceIDTGC(respWithCookie); ok {
				logInfo("Get cookie SOURCEID_TGC: %s", sourceId)
				resp.SourceID = sourceId
				haveSourceID = true
			}
		case resp.Ticket = <-ticketCh:
			logDebug("Playwright: Ticket channel get msg.")
			logInfo("Get Ticket: %s", resp.Ticket)
			haveTicket = true
		case <-deadlineCh:
			logError("Wait cookie or ticket time out.")
			return nil, fmt.Errorf("Timed out.")
		}

		// ticket与cookie都收集到
		if haveTicket && haveSourceID {
			logInfo("Both ticket and cookie collected.")
			break waitLoop
		}
	}
	logInfo("Get CasResp: SourceID = %s, Ticket = %s", resp.SourceID, resp.Ticket)
	return resp, nil
}

// allowedHosts 是登录流程必须放行的主机名，逐字精确匹配，不做任何子域推导：
var allowedHosts = []string{
	"sso.ecnu.edu.cn",      // CAS 登录页、POST /login 与带 ticket 的 302
	"sso-self.ecnu.edu.cn", // service 为空时 302 落到的 cas-success 页
	"c.dun.163.com",        // 易盾验证码脚本与 check 接口
	"dun.163.com",          // 易盾主域
	"cstaticdun.126.net",   // 易盾验证码静态资源
	"localhost",            // 本地回环（调试/驱动），避免误伤
}

// hostResolverRules 把 Chromium 的 DNS 收成白名单：
// 先 MAP * ~NOTFOUND 让所有域名解析失败，再用 EXCLUDE 逐个放行登录流程需要的主机。
func hostResolverRules() string {
	rules := []string{"MAP * ~NOTFOUND"}
	for _, host := range allowedHosts {
		rules = append(rules, "EXCLUDE "+host)
	}
	return "--host-resolver-rules=" + strings.Join(rules, ", ")
}

// 在 Playwright 流程中打印页面日志
func watchLog(page playwright.Page) {
	page.OnRequest(func(r playwright.Request) {
		headers, _ := r.AllHeaders()
		body, _ := r.PostData()
		logDebug("Playwright: Request URL %s", r.URL())
		logDebug("Playwright: Request Headers %v", headers)
		logDebug("Playwright: Request Body %s", truncate(body, 512))
	})
	page.OnResponse(func(r playwright.Response) {
		if r.Status() < 400 && r.Request().ResourceType() != "document" {
			return // 正常加载的静态资源不打正文，降低开销
		}
		headers, _ := r.AllHeaders()
		body, err := r.Body()
		if err != nil {
			logDebug("Playwright: Response Body error %s", err)
			return
		}
		logDebug("Playwright: Response URL %d %s", r.Status(), r.URL())
		logDebug("Playwright: Response Headers %v", headers)
		logDebug("Playwright: Response Body %s", truncate(string(body), 1024))
	})
}

// truncate 截断过长内容，避免整页 HTML 淹没日志。
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func watchTicket(page playwright.Page) <-chan string {
	ticketCh := make(chan string, 1)
	page.OnRequest(func(r playwright.Request) {
		ticket := matchTicket(r.URL())
		if ticket == "" {
			return
		}
		select {
		case ticketCh <- ticket:
			logDebug("Playwright: Ticket channel send msg.")
		default: // 已经收到过 ticket，丢弃
			logDebug("Playwright: Ticket already received, drop msg.")
		}
	})
	return ticketCh
}

func watchSourceId(page playwright.Page) chan playwright.Response {
	respCh := make(chan playwright.Response, 512)

	page.OnResponse(func(r playwright.Response) {
		select {
		case respCh <- r:
		default: // 队列已满，丢弃
			logDebug("Playwright: Response channel full, drop msg.")
		}
	})
	return respCh
}

// loginPageURL 拼出 CAS 登录页地址（service 会被正确 urlencode）。
func loginPageURL(service string) (string, error) {
	u, err := url.Parse("https://sso.ecnu.edu.cn/login")
	if err != nil {
		logError("Failed to parse login url: %s", err)
		return "", err
	}
	q := u.Query()
	q.Set("service", service)
	u.RawQuery = q.Encode()
	logDebug("Build login URL for service %s: %s", service, u.String())
	return u.String(), nil
}

func dropResps(ch chan playwright.Response, stop <-chan struct{}) {
	logDebug("Playwright: Start dropResps.")
	defer logDebug("Playwright: Stop dropResps.")
	for {
		select {
		case <-stop:
			return
		case <-ch:
		}
	}
}

func submitLogin(page playwright.Page) error {
	submitSelectors := []string{
		`#submitBtn`,
		`button#submitBtn[nz-button]`,
		`button.login-button`,
		`button.ant-btn.login-button`,
		`button:has-text("立即登录")`,
		`//button[.//span[text()="立即登录"]]`,
	}

	var lastErr error
	for _, sel := range submitSelectors {
		if !strings.HasPrefix(page.URL(), "https://sso.ecnu.edu.cn/login") {
			logDebug("Left login page, assume submitted.")
			return nil
		}
		if err := page.Locator(sel).Click(playwright.LocatorClickOptions{Timeout: playwright.Float(1500)}); err != nil {
			logDebug("Submit selector failed: %s", sel)
			lastErr = err
			continue
		}
		logDebug("Submit with selector: %s", sel)
		return nil
	}
	logError("All submit selectors failed: %s", lastErr)
	return lastErr
}

func fillLoginForm(page playwright.Page, opt *CasOptions) error {
	userSelectors := []string{
		`#nameInput`,
		`input#nameInput[name="username"]`,
		`input[name="username"]`,
		`input[autocomplete="username"]`,
		`input[nz-input][placeholder*="学工号"]`,
		`input.ant-input[name="username"]`,
		`form input[name="username"]:not([readonly]):not([disabled])`,
	}
	user, err := waitAnyVisible(page, userSelectors, 30*time.Second)
	if err != nil {
		logError("Failed to find username input: %s", err)
		return fmt.Errorf("Failed to find username input: %s", err)
	}
	if err := fillVerified(user, opt.Account); err != nil {
		logError("Failed to fill username: %s", err)
		return fmt.Errorf("Failed to fill username: %s", err)
	}

	passSelectors := []string{
		`input[type="password"]`,
		`input[autocomplete="new-password"]`,
		`input[placeholder*="密码"]`,
		`form input.ant-input[type="password"]`,
		`input[nz-input][type="password"]`,
		`input[libnochinese][type="password"]`,
	}
	pass, err := waitAnyVisible(page, passSelectors, 30*time.Second)
	if err != nil {
		logError("Failed to find password input: %s", err)
		return fmt.Errorf("Failed to find password input: %s", err)
	}
	if err := fillVerified(pass, opt.Password); err != nil {
		logError("Failed to fill password: %s", err)
		return fmt.Errorf("Failed to fill password: %s", err)
	}

	return nil
}

// fillVerified 填入后回读校验，值被页面覆盖时重试。
func fillVerified(loc playwright.Locator, value string) error {
	var err error
	for i := 0; i < 3; i++ {
		if err = loc.Fill(value); err != nil {
			continue
		}
		if got, verr := loc.InputValue(); verr == nil && got == value {
			return nil
		}
	}
	if err == nil {
		err = fmt.Errorf("input value not persisted")
	}
	return err
}

// waitAnyVisible 等待任一选择器可见，返回该元素的定位器。
func waitAnyVisible(page playwright.Page, selectors []string, timeout time.Duration) (playwright.Locator, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		sel, err := visibleSelector(page, selectors)
		if err == nil && sel != "" {
			logDebug("Use selector: %s", sel)
			return page.Locator(sel).First(), nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	logDebug("Wait any visible timed out after %s", timeout)
	return nil, fmt.Errorf("Timed out.")
}

// visibleSelector 在页面内挑出第一个可见的匹配选择器，避开 strict 模式歧义。
func visibleSelector(page playwright.Page, selectors []string) (string, error) {
	const js = `(sels) => {
		for (const s of sels) {
			const el = document.querySelector(s);
			if (!el) continue;
			const rect = el.getBoundingClientRect();
			if (rect.width > 0 && rect.height > 0 && getComputedStyle(el).visibility !== 'hidden') return s;
		}
		return '';
	}`
	res, err := page.Evaluate(js, selectors)
	if err != nil {
		return "", err
	}
	sel, _ := res.(string)
	return sel, nil
}

func matchTicket(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		logDebug("Failed to parse request url %s: %s", rawURL, err)
		return ""
	}
	q := u.Query()
	return q.Get("ticket")
}

// sourceIDTGC 从一条响应的 Set-Cookie 头里精确取出 SOURCEID_TGC 的值。
func sourceIDTGC(resp playwright.Response) (string, bool) {
	values, err := resp.HeaderValues("set-cookie")
	if err != nil {
		logDebug("Failed to get set-cookie header: %s", err)
		return "", false
	}

	for _, raw := range values {
		pair, _, _ := strings.Cut(raw, ";")
		name, value, ok := strings.Cut(pair, "=")
		if !ok || strings.TrimSpace(name) != "SOURCEID_TGC" {
			continue
		}

		value = strings.TrimSpace(value)
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
		}
		if value == "" {
			continue
		}
		return value, true
	}
	return "", false
}

// pwSession 独占管理一整套 playwright 资源（driver/browser/context/page），
// 外部只需持有 session 本身，结束时调用 Close 释放全部资源。
type pwSession struct {
	pw      *playwright.Playwright
	browser playwright.Browser
	ctx     playwright.BrowserContext
	page    playwright.Page
}

func (s *pwSession) Close() {
	logDebug("Close playwright session.")
	if s.page != nil {
		_ = s.page.Close()
	}
	if s.ctx != nil {
		_ = s.ctx.Close()
	}
	if s.browser != nil {
		_ = s.browser.Close()
	}
	if s.pw != nil {
		_ = s.pw.Stop()
	}
}

func newPwSession() (*pwSession, error) {
	logInfo("Start newPwSession.")
	pw, err := playwright.Run()
	if err != nil {
		logError("Failed to start playwright: %s", err)
		return nil, fmt.Errorf("Failed to start playwright: %s", err)
	}
	session := &pwSession{pw: pw}

	launchArgs := []string{
		"--lang=zh-CN",
		"--disable-blink-features=AutomationControlled",
		"--hide-scrollbars",
		"--mute-audio",
		hostResolverRules(), // 在网络层启用白名单，过滤其他域名，防止ticket被提前消费。
	}
	if noSandbox {
		logDebug("Run browser with --no-sandbox.")
		launchArgs = append(launchArgs, "--no-sandbox", "--disable-dev-shm-usage")
	}
	logDebug("Playwright launch args: %v", launchArgs)
	launchOpts := playwright.BrowserTypeLaunchOptions{
		Headless: playwright.Bool(true),
		Args:     launchArgs,
	}

	browser, err := pw.Chromium.Launch(launchOpts)
	if err != nil {
		logError("Failed to launch browser: %s", err)
		_ = pw.Stop()
		return nil, fmt.Errorf("Failed to launch browser: %s", err)
	}
	session.browser = browser

	ctxOpts := playwright.BrowserNewContextOptions{
		Locale:    playwright.String("zh-CN"),
		UserAgent: playwright.String("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:158.0) Gecko/20100101 Firefox/158.0"),
		Viewport:  &playwright.Size{Width: 1920, Height: 1080},
	}
	ctx, err := browser.NewContext(ctxOpts)
	if err != nil {
		logError("Failed to create browser context: %s", err)
		session.Close()
		return nil, fmt.Errorf("Failed to create browser context: %s", err)
	}
	session.ctx = ctx

	page, err := ctx.NewPage()
	if err != nil {
		logError("Failed to create page: %s", err)
		session.Close()
		return nil, fmt.Errorf("Failed to create page: %s", err)
	}
	session.page = page
	logInfo("Playwright session ready.")
	return session, nil
}
