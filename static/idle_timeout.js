
/* ==============================================
   ATELIER STUDIO
   10-SECOND ABSOLUTE SESSION TIMEOUT

   Temporary testing mode.
   Mouse movement and dashboard activity cannot
   extend the authenticated session.
============================================== */

(() => {
    "use strict";

    if (window.__atelierIdleInitialized) {
        return;
    }

    window.__atelierIdleInitialized = true;

    const STATUS_URL = "/session-idle/status";
    const LOGIN_URL = "/?timeout=1";
    const LOGOUT_URL = "/logout";

    const SESSION_SECONDS = 10;
    const WARN_AT = 5;
    const STATUS_INTERVAL = 1000;

    function initialize() {
        if (!document.body) return;

        let csrf = "";
        let deadline = Date.now() + SESSION_SECONDS * 1000;
        let checking = false;
        let redirected = false;
        let showing = false;
        let previousFocus = null;

        const logoutToken = document.querySelector(
            'form[action="/logout"] input[name="csrf_token"]'
        );

        if (logoutToken) {
            csrf = logoutToken.value || "";
        }

        // ======================================
        // BUILD THE EXISTING WARNING DESIGN
        // ======================================

        const backdrop = document.createElement("div");

        backdrop.id = "atelier-idle-backdrop";
        backdrop.className = "atelier-idle-backdrop";
        backdrop.hidden = true;

        backdrop.innerHTML = `
            <section
                class="atelier-idle-dialog"
                role="alertdialog"
                aria-modal="true"
                aria-labelledby="atelier-idle-title"
                aria-describedby="atelier-idle-description"
                tabindex="-1"
            >
                <div class="atelier-idle-brand">
                    <span
                        class="atelier-idle-brand-star"
                        aria-hidden="true"
                    >✦</span>
                    ATELIER ACCOUNT SECURITY
                </div>

                <div
                    class="atelier-idle-shield"
                    aria-hidden="true"
                >
                    <svg viewBox="0 0 64 64"
                         xmlns="http://www.w3.org/2000/svg">
                        <path
                            d="M32 6L49 13V29C49 40 41 49 32 55C23 49 15 40 15 29V13L32 6Z"
                        />
                        <path d="M32 22V34"/>
                        <circle
                            cx="32"
                            cy="41"
                            r="1.4"
                            fill="#71454e"
                            stroke="none"
                        />
                    </svg>
                </div>

                <p class="atelier-idle-eyebrow">
                    YOUR PRIVACY MATTERS
                </p>

                <h2
                    id="atelier-idle-title"
                    class="atelier-idle-title"
                >
                    Your session is
                    <em>about to expire.</em>
                </h2>

                <p
                    id="atelier-idle-description"
                    class="atelier-idle-description"
                >
                    For this security test, Atelier
                    automatically signs you out
                    10 seconds after login, even if
                    you are actively using the dashboard.
                </p>

                <div class="atelier-idle-countdown">
                    <p class="atelier-idle-countdown-label">
                        Time remaining
                    </p>

                    <time
                        id="atelier-idle-time"
                        class="atelier-idle-time"
                        datetime="PT5S"
                        role="timer"
                        aria-live="off"
                    >00:05</time>

                    <span class="atelier-idle-countdown-caption">
                        Before automatic sign-out
                    </span>

                    <div
                        id="atelier-idle-meter"
                        class="atelier-idle-meter"
                        role="progressbar"
                        aria-label="Session time remaining"
                        aria-valuemin="0"
                        aria-valuemax="5"
                        aria-valuenow="5"
                    >
                        <span
                            id="atelier-idle-meter-fill"
                            class="atelier-idle-meter-fill"
                        ></span>
                    </div>
                </div>

                <div class="atelier-idle-actions">
                    <button
                        type="button"
                        id="atelier-idle-stay"
                        class="atelier-idle-button atelier-idle-stay"
                        disabled
                        title="Absolute sessions cannot be extended"
                    >
                        Fixed Session
                    </button>

                    <button
                        type="button"
                        id="atelier-idle-logout"
                        class="atelier-idle-button atelier-idle-logout"
                    >
                        Log Out
                    </button>
                </div>

                <p
                    id="atelier-idle-feedback"
                    class="atelier-idle-feedback"
                    role="status"
                    aria-live="polite"
                    hidden
                ></p>

                <div class="atelier-idle-footnote">
                    <span aria-hidden="true">◇</span>
                    Thoughtfully tailored.
                    Carefully protected.
                </div>
            </section>
        `;

        document.body.appendChild(backdrop);

        const dialog = backdrop.querySelector(
            ".atelier-idle-dialog"
        );

        const timeDisplay = document.getElementById(
            "atelier-idle-time"
        );

        const progress = document.getElementById(
            "atelier-idle-meter"
        );

        const progressFill = document.getElementById(
            "atelier-idle-meter-fill"
        );

        const stay = document.getElementById(
            "atelier-idle-stay"
        );

        const leave = document.getElementById(
            "atelier-idle-logout"
        );

        const feedback = document.getElementById(
            "atelier-idle-feedback"
        );

        // ======================================
        // TIMER HELPERS
        // ======================================

        function remaining() {
            return Math.max(
                0,
                Math.ceil((deadline - Date.now()) / 1000)
            );
        }

        function formatTime(seconds) {
            const minutes = Math.floor(seconds / 60);
            const secs = seconds % 60;

            return (
                String(minutes).padStart(2, "0") +
                ":" +
                String(secs).padStart(2, "0")
            );
        }

        function toLogin() {
            if (redirected) return;

            redirected = true;
            window.location.replace(LOGIN_URL);
        }

        function showFeedback(message) {
            feedback.textContent = message;
            feedback.hidden = !message;
        }

        // ======================================
        // WARNING VISIBILITY
        // ======================================

        function setWarning(value) {
            if (showing === value) return;

            showing = value;
            backdrop.hidden = !value;

            document.body.classList.toggle(
                "atelier-idle-dialog-open",
                value
            );

            if (value) {
                previousFocus = document.activeElement;
                showFeedback(
                    "This session cannot be extended."
                );
                leave.focus();
            } else {
                showFeedback("");

                if (
                    !redirected &&
                    previousFocus &&
                    previousFocus.isConnected &&
                    typeof previousFocus.focus === "function"
                ) {
                    previousFocus.focus();
                }

                previousFocus = null;
            }
        }

        // ======================================
        // UPDATE COUNTDOWN
        // ======================================

        function refreshDisplay() {
            if (redirected) return;

            const seconds = remaining();

            if (seconds <= 0) {
                timeDisplay.textContent = "00:00";

                progress.setAttribute(
                    "aria-valuenow",
                    "0"
                );

                progressFill.style.transform =
                    "scaleX(0)";

                // The server validates the expiry;
                // this prevents a stale dashboard.
                checkStatus();
                return;
            }

            if (seconds > WARN_AT) {
                setWarning(false);
                return;
            }

            setWarning(true);

            timeDisplay.textContent = formatTime(seconds);

            timeDisplay.setAttribute(
                "datetime",
                "PT" + seconds + "S"
            );

            const fraction = Math.min(
                1,
                seconds / WARN_AT
            );

            progressFill.style.transform =
                "scaleX(" + fraction + ")";

            progress.setAttribute(
                "aria-valuenow",
                String(seconds)
            );

            timeDisplay.classList.toggle(
                "is-urgent",
                seconds <= 5
            );

            progressFill.classList.toggle(
                "is-urgent",
                seconds <= 5
            );
        }

        // ======================================
        // ASK SERVER FOR REAL REMAINING TIME
        // ======================================

        async function checkStatus() {
            if (checking || redirected) return;

            checking = true;

            try {
                const response = await fetch(
                    STATUS_URL,
                    {
                        credentials: "same-origin",
                        cache: "no-store",
                        headers: {
                            "Accept": "application/json"
                        }
                    }
                );

                if (
                    response.status === 401 ||
                    response.status === 403
                ) {
                    toLogin();
                    return;
                }

                if (
                    !response.ok ||
                    response.redirected
                ) {
                    return;
                }

                const state = await response.json();

                if (!state.authenticated) {
                    toLogin();
                    return;
                }

                if (state.csrf_token) {
                    csrf = state.csrf_token;
                }

                const seconds = Number(
                    state.remaining
                );

                if (!Number.isFinite(seconds)) {
                    return;
                }

                // Server is authoritative.
                // No activity event can increase this time.
                deadline = Date.now() +
                    Math.max(0, seconds) * 1000;

                // If integer rounding places the client
                // at zero slightly early, the next status
                // poll will confirm the actual expiry.
                if (seconds <= 0) {
                    setWarning(true);
                } else {
                    refreshDisplay();
                }

            } catch (error) {
                console.warn(
                    "Could not verify session status."
                );
            } finally {
                checking = false;
            }
        }

        // ======================================
        // MANUAL CSRF-PROTECTED LOGOUT
        // ======================================

        leave.addEventListener("click", function () {
            if (redirected) return;

            if (!csrf) {
                showFeedback(
                    "Unable to confirm logout. Please try again."
                );
                checkStatus();
                return;
            }

            const form = document.createElement("form");
            form.method = "POST";
            form.action = LOGOUT_URL;

            const token = document.createElement("input");
            token.type = "hidden";
            token.name = "csrf_token";
            token.value = csrf;

            form.appendChild(token);
            document.body.appendChild(form);

            leave.disabled = true;
            stay.disabled = true;

            form.submit();
        });

        // ======================================
        // KEYBOARD CONTROL FOR WARNING
        // ======================================

        document.addEventListener(
            "keydown",
            function (event) {
                if (!showing) return;

                if (event.key === "Escape") {
                    event.preventDefault();
                }

                if (event.key === "Tab") {
                    event.preventDefault();
                    leave.focus();
                }
            }
        );

        // ======================================
        // CHECK WHEN RETURNING TO THE PAGE
        // ======================================

        document.addEventListener(
            "visibilitychange",
            function () {
                if (!document.hidden) {
                    checkStatus();
                }
            }
        );

        window.addEventListener(
            "pageshow",
            function () {
                checkStatus();
            }
        );

        // ======================================
        // INITIALIZE SESSION MONITORING
        // ======================================

        checkStatus();

        window.setInterval(
            checkStatus,
            STATUS_INTERVAL
        );

        window.setInterval(
            refreshDisplay,
            250
        );

        // Intentionally NO mousemove, pointerdown,
        // keydown, scroll, touchstart, or activity-
        // based session renewal handlers.
    }

    if (document.readyState === "loading") {
        document.addEventListener(
            "DOMContentLoaded",
            initialize,
            { once: true }
        );
    } else {
        initialize();
    }
})();
