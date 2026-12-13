<#import "template.ftl" as layout>
<#--
  Errors where the sign-in attempt itself is gone: the page stayed open past the login timeout, or the sign-in
  service restarted meanwhile. Keycloak's own "restart" link needs the very cookie that is missing, so it only
  shows this page again. The way out is a fresh sign-in started by the application: the button goes there, and
  the page takes the user there once by itself (not again within a minute, so disabled cookies cannot loop).
-->
<#assign expired = false>
<#if message??>
    <#list ["cookieNotFoundMessage", "staleCodeMessage", "expiredCodeMessage", "expiredActionMessage", "loginTimeout"] as key>
        <#if message.summary == msg(key)><#assign expired = true></#if>
    </#list>
</#if>
<#-- The application's address (the client's base URL); "/" where Keycloak is served under the application's own address -->
<#assign appUrl = "/">
<#if client?? && client.baseUrl?has_content><#assign appUrl = client.baseUrl></#if>
<@layout.registrationLayout displayMessage=false; section>
    <#if section = "header">
        <#if expired>Your sign-in page expired<#else>${kcSanitize(msg("errorTitle"))?no_esc}</#if>
    <#elseif section = "form">
        <div id="kc-error-message">
            <#if expired>
                <div class="ns-alert ns-alert-info" role="status">
                    <span class="ns-alert-icon" aria-hidden="true"></span>
                    <span class="ns-alert-text" id="ns-expired-text">It stayed open too long, or the sign-in service restarted meanwhile. Nothing is lost: sign in again to continue.</span>
                </div>
                <div class="ns-buttons">
                    <a id="ns-sign-in-again" class="ns-btn ns-btn-primary ns-btn-block" href="${appUrl}">
                        <span class="ns-btn-label">Sign in again</span>
                        <svg class="ns-btn-arrow" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="m13 6 6 6-6 6"/></svg>
                    </a>
                </div>
                <script>
                    (function () {
                        var link = document.getElementById('ns-sign-in-again');
                        var text = document.getElementById('ns-expired-text');
                        try {
                            // The application the last sign-in page came from (saved by login.ftl): right for every
                            // address the app is reached by (localhost, a LAN address, the public name)
                            var saved = window.localStorage.getItem('ns-app-origin');
                            if (saved && /^https?:\/\/[^/]+\/$/.test(saved)) link.href = saved;
                        } catch (e) { /* storage blocked: the configured address */ }
                        try {
                            var key = 'ns-sign-in-restarted';
                            var last = Number(window.sessionStorage.getItem(key) || 0);
                            if (Date.now() - last > 60000) {
                                window.sessionStorage.setItem(key, String(Date.now()));
                                text.textContent = 'It stayed open too long, or the sign-in service restarted meanwhile. Taking you back to sign in…';
                                window.setTimeout(function () { window.location.replace(link.href); }, 1200);
                            } else {
                                // Back here within a minute: the browser is not keeping the sign-in cookie
                                text.textContent = 'Signing in failed again right away. Allow cookies for this site in your browser, then sign in again.';
                            }
                        } catch (e) { /* storage blocked: the button still works */ }
                    })();
                </script>
            <#else>
                <div class="ns-alert ns-alert-error" role="alert">
                    <span class="ns-alert-icon" aria-hidden="true"></span>
                    <span class="ns-alert-text">${kcSanitize(message.summary)?no_esc}</span>
                </div>
                <div class="ns-buttons">
                    <a class="ns-btn ns-btn-primary ns-btn-block" href="${url.loginRestartFlowUrl}">
                        <span class="ns-btn-label">${msg("doLogIn")}</span>
                        <svg class="ns-btn-arrow" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="m13 6 6 6-6 6"/></svg>
                    </a>
                    <#if !skipLink??>
                        <a id="backToApplication" class="ns-link ns-center" href="${appUrl}">${msg("backToApplication")}</a>
                    </#if>
                </div>
            </#if>
        </div>
    </#if>
</@layout.registrationLayout>
