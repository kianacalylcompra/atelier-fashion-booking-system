
/* ============================================================
   ATELIER STUDIO
   FINAL 15-MINUTE IDLE SESSION TIMEOUT

   - 15 minutes without activity: automatic logout
   - 60-second warning countdown
   - Mouse, keyboard, touch and scroll reset idle time
   - Stay Signed In button extends the session
   - Server verifies the actual expiration time
   - Background status checks do not renew the session
   ============================================================ */

(() => {
    "use strict";

    if (window.__atelierIdleInitialized) {
        return;
    }

    window.__atelierIdleInitialized = true;

    const STATUS_URL = "/session-idle/status";
    const STAY_URL = "/session-idle/stay";
    const LOGIN_URL = "/?timeout=1";
    const LOGOUT_URL = "/logout";

    const DEFAULT_SESSION_SECONDS = 15 * 60;
    const DEFAULT_WARNING_SECONDS = 60;

    const STATUS_INTERVAL = 5000;
    const DISPLAY_INTERVAL = 250;

    // Limit automatic activity requests to one every 15 seconds.
    const ACTIVITY_THROTTLE_MS = 15000;

    function initialize() {
        if (!document.body) {
            return;
        }

        let csrf = "";

        let deadline =
            Date.now() + DEFAULT_SESSION_SECONDS * 1000;

        let warningSeconds = DEFAULT_WARNING_SECONDS;

        let checking = false;
        let extending = false;
        let redirected = false;
        let showing = false;

        let lastActivityRequest = 0;
        let previousFocus = null;

        const logoutToken = document.querySelector(
            'form[action="/logout"] input[name="csrf_token"]'
        );

        if (logoutToken) {
            csrf = logoutToken.value || "";
        }

        // ====================================================
        // BUILD EXISTING ATELIER WARNING DESIGN
        // ====================================================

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
                    <svg
                        viewBox="0 0 64 64"
                        xmlns="http://www.w3.org/2000/svg"
                    >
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
                    For your account security, Atelier
                    automatically signs you out after
                    15 minutes of inactivity.
                    Select Stay Signed In to continue
                    your session.
                </p>

                <div class="atelier-idle-countdown">
                    <p class="atelier-idle-countdown-label">
                        Time remaining
                    </p>

                    <time
                        id="atelier-idle-time"
                        class="atelier-idle-time"
                        datetime="PT60S"
                        role="timer"
                        aria-live="off"
                    >01:00</time>

                    <span class="atelier-idle-countdown-caption">
                        Before automatic sign-out
                    </span>

                    <div
                        id="atelier-idle-meter"
                        class="atelier-idle-meter"
                        role="progressbar"
                        aria-label="Session time remaining"
                        aria-valuemin="0"
                        aria-valuemax="60"
                        aria-valuenow="60"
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
                    >
                        Stay Signed In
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

        // ====================================================
        // TIMER HELPERS
        // ====================================================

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

        function updateDeadline(seconds) {
            deadline =
                Date.now() + Math.max(0, seconds) * 1000;
        }

        function toLogin() {
            if (redirected) {
                return;
            }

            redirected = true;
            window.location.replace(LOGIN_URL);
        }

        function showFeedback(message) {
            feedback.textContent = message;
            feedback.hidden = !message;
        }

        // ====================================================
        // WARNING VISIBILITY
        // ====================================================

        function setWarning(value) {
            if (showing === value) {
                return;
            }

            showing = value;
            backdrop.hidden = !value;

            document.body.classList.toggle(
                "atelier-idle-dialog-open",
                value
            );

            if (value) {
                previousFocus = document.activeElement;

                showFeedback("");

                stay.disabled = false;
                leave.disabled = false;

                stay.focus();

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

        // ====================================================
        // UPDATE WARNING COUNTDOWN
        // ====================================================

        function refreshDisplay() {
            if (redirected) {
                return;
            }

            const seconds = remaining();

            if (seconds <= 0) {
                timeDisplay.textContent = "00:00";

                progress.setAttribute(
                    "aria-valuenow",
                    "0"
                );

                progressFill.style.transform =
                    "scaleX(0)";

                // The Flask server confirms actual expiration.
                checkStatus();
                return;
            }

            if (seconds > warningSeconds) {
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
                seconds / warningSeconds
            );

            progressFill.style.transform =
                "scaleX(" + fraction + ")";

            progress.setAttribute(
                "aria-valuemax",
                String(warningSeconds)
            );

            progress.setAttribute(
                "aria-valuenow",
                String(seconds)
            );

            timeDisplay.classList.toggle(
                "is-urgent",
                seconds <= 10
            );

            progressFill.classList.toggle(
                "is-urgent",
                seconds <= 10
            );
        }

        // ====================================================
        // CHECK AUTHENTICATED SESSION WITH THE SERVER
        // ====================================================

        async function checkStatus() {
            if (checking || redirected || extending) {
                return;
            }

            checking = true;

            try {
                const response = await fetch(
                    STATUS_URL,
                    {
                        method: "GET",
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

                if (!response.ok || response.redirected) {
                    return;
                }

                const state = await response.json();

                if (!state.authenticated || state.expired) {
                    toLogin();
                    return;
                }

                if (state.csrf_token) {
                    csrf = state.csrf_token;
                }

                if (
                    Number.isFinite(
                        Number(state.warning_seconds)
                    )
                ) {
                    warningSeconds = Number(
                        state.warning_seconds
                    );
                }

                const seconds = Number(state.remaining);

                if (!Number.isFinite(seconds)) {
                    return;
                }

                updateDeadline(seconds);
                refreshDisplay();

            } catch (error) {
                console.warn(
                    "Could not verify session status.",
                    error
                );

            } finally {
                checking = false;
            }
        }

        // ====================================================
        // EXTEND SESSION THROUGH CSRF-PROTECTED POST REQUEST
        // ====================================================

        async function extendSession(showResult = false) {
            if (extending || redirected) {
                return;
            }

            if (remaining() <= 0) {
                await checkStatus();
                return;
            }

            if (!csrf) {
                await checkStatus();

                if (!csrf) {
                    if (showResult) {
                        showFeedback(
                            "Unable to verify your session. " +
                            "Please try again."
                        );
                    }
                    return;
                }
            }

            extending = true;

            if (showResult) {
                stay.disabled = true;

                showFeedback(
                    "Extending your session..."
                );
            }

            try {
                const response = await fetch(
                    STAY_URL,
                    {
                        method: "POST",
                        credentials: "same-origin",
                        cache: "no-store",
                        headers: {
                            "Accept": "application/json",
                            "X-CSRFToken": csrf
                        }
                    }
                );

                if (
                    response.status === 401 ||
                    response.status === 403
                ) {
                    if (response.status === 401) {
                        toLogin();
                    } else {
                        showFeedback(
                            "Security verification failed. " +
                            "Please try again."
                        );
                    }
                    return;
                }

                if (!response.ok || response.redirected) {
                    throw new Error(
                        "Unable to extend session."
                    );
                }

                const state = await response.json();

                if (!state.authenticated || state.expired) {
                    toLogin();
                    return;
                }

                if (state.extended) {
                    const seconds = Number(
                        state.remaining
                    );

                    if (Number.isFinite(seconds)) {
                        updateDeadline(seconds);
                    }

                    lastActivityRequest = Date.now();

                    setWarning(false);
                    refreshDisplay();
                }

            } catch (error) {
                if (showResult) {
                    showFeedback(
                        "Unable to extend the session. " +
                        "Check your connection and try again."
                    );
                }

                console.warn(
                    "Session extension failed.",
                    error
                );

            } finally {
                extending = false;
                stay.disabled = false;
            }
        }

        // ====================================================
        // AUTOMATIC RENEWAL FROM REAL USER ACTIVITY
        // ====================================================

        function registerActivity() {
            if (redirected || showing || document.hidden) {
                return;
            }

            if (remaining() <= 0) {
                checkStatus();
                return;
            }

            const now = Date.now();

            if (
                now - lastActivityRequest <
                ACTIVITY_THROTTLE_MS
            ) {
                return;
            }

            lastActivityRequest = now;

            extendSession(false);
        }

        const activityOptions = {
            passive: true
        };

        document.addEventListener(
            "pointerdown",
            registerActivity,
            activityOptions
        );

        document.addEventListener(
            "mousemove",
            registerActivity,
            activityOptions
        );

        document.addEventListener(
            "keydown",
            registerActivity,
            activityOptions
        );

        document.addEventListener(
            "touchstart",
            registerActivity,
            activityOptions
        );

        document.addEventListener(
            "scroll",
            registerActivity,
            activityOptions
        );

        document.addEventListener(
            "wheel",
            registerActivity,
            activityOptions
        );

        // ====================================================
        // STAY SIGNED IN BUTTON
        // ====================================================

        stay.addEventListener(
            "click",
            function () {
                extendSession(true);
            }
        );

        // ====================================================
        // MANUAL CSRF-PROTECTED LOGOUT
        // ====================================================

        leave.addEventListener(
            "click",
            function () {
                if (redirected) {
                    return;
                }

                if (!csrf) {
                    showFeedback(
                        "Unable to verify logout. " +
                        "Please try again."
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
            }
        );

        // ====================================================
        // KEYBOARD ACCESSIBILITY
        // ====================================================

        document.addEventListener(
            "keydown",
            function (event) {
                if (!showing) {
                    return;
                }

                if (event.key === "Escape") {
                    event.preventDefault();
                }

                if (event.key !== "Tab") {
                    return;
                }

                const buttons = [
                    stay,
                    leave
                ].filter((button) => !button.disabled);

                if (buttons.length === 0) {
                    event.preventDefault();
                    dialog.focus();
                    return;
                }

                const first = buttons[0];
                const last = buttons[buttons.length - 1];

                if (
                    event.shiftKey &&
                    document.activeElement === first
                ) {
                    event.preventDefault();
                    last.focus();

                } else if (
                    !event.shiftKey &&
                    document.activeElement === last
                ) {
                    event.preventDefault();
                    first.focus();
                }
            }
        );

        // ====================================================
        // CHECK SESSION WHEN RETURNING TO THE PAGE
        // ====================================================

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

        // ====================================================
        // INITIALIZE MONITORING
        // ====================================================

        checkStatus();

        window.setInterval(
            checkStatus,
            STATUS_INTERVAL
        );

        window.setInterval(
            refreshDisplay,
            DISPLAY_INTERVAL
        );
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
