
/* ==========================================
   ATELIER STUDIO
   LOGIN AND REGISTRATION INTERACTIONS
========================================== */

(function () {
    "use strict";

    // ======================================
    // AUTHENTICATION TABS
    // ======================================

    const tabs = document.querySelectorAll("[data-tab]");
    const panels = document.querySelectorAll("[data-panel]");

    function selectTab(name) {
        tabs.forEach(tab => {
            const active = tab.dataset.tab === name;

            tab.classList.toggle("active", active);
            tab.setAttribute("aria-selected", String(active));
            tab.tabIndex = active ? 0 : -1;
        });

        panels.forEach(panel => {
            panel.hidden = panel.dataset.panel !== name;
        });

        const url = new URL(window.location.href);

        if (name === "register") {
            url.searchParams.set("mode", "register");
        } else {
            url.searchParams.delete("mode");
        }

        window.history.replaceState(
            {},
            "",
            url.pathname + url.search + url.hash
        );
    }

    tabs.forEach(tab => {
        tab.addEventListener("click", () => {
            if (!tab.disabled) {
                selectTab(tab.dataset.tab);
            }
        });
    });

    document.querySelectorAll("[data-switch]").forEach(button => {
        button.addEventListener("click", () => {
            if (button.disabled) return;

            const name = button.dataset.switch;
            selectTab(name);

            const firstInput = document.querySelector(
                '[data-panel="' + name +
                '"] input:not([type="hidden"])'
            );

            if (firstInput) firstInput.focus();
        });
    });

    // ======================================
    // PASSWORD VISIBILITY
    // ======================================

    document.querySelectorAll("[data-target]").forEach(button => {
        button.addEventListener("click", () => {
            const input = document.getElementById(
                button.dataset.target
            );

            if (!input) return;

            const show = input.type === "password";
            input.type = show ? "text" : "password";
            button.textContent = show ? "Hide" : "Show";

            button.setAttribute(
                "aria-label",
                show ? "Hide password" : "Show password"
            );

            button.setAttribute(
                "aria-pressed",
                String(show)
            );
        });
    });

    // ======================================
    // PASSWORD STRENGTH
    // ======================================

    const registrationForm = document.getElementById(
        "registration-form"
    );

    const passwordInput = document.getElementById(
        "register-password"
    );

    const strengthText = document.getElementById(
        "strength-text"
    );

    const strengthProgress = document.getElementById(
        "strength-progress"
    );

    const strengthBars = document.querySelectorAll(
        "#strength-progress .strength-bar"
    );

    function calculateStrength(password) {
        if (!password.length) return 0;

        const validLength =
            password.length >= 8 &&
            password.length <= 64;

        const validTypes =
            /[a-z]/.test(password) &&
            /[A-Z]/.test(password) &&
            /[0-9]/.test(password) &&
            /[^A-Za-z0-9]/.test(password);

        if (!validLength || !validTypes) {
            return 1;
        }

        return password.length >= 12 ? 3 : 2;
    }

    function updateStrength() {
        const strength = calculateStrength(
            passwordInput.value
        );

        const labels = [
            "—",
            "Weak",
            "Medium",
            "Strong"
        ];

        const classes = [
            "",
            "weak",
            "medium",
            "strong"
        ];

        strengthText.textContent = labels[strength];
        strengthText.className = "strength-text";

        if (classes[strength]) {
            strengthText.classList.add(
                classes[strength]
            );
        }

        strengthProgress.setAttribute(
            "aria-valuenow",
            String(strength)
        );

        strengthProgress.setAttribute(
            "aria-valuetext",
            labels[strength]
        );

        const activeBars = [0, 1, 2, 4][strength];

        strengthBars.forEach((bar, index) => {
            bar.className = "strength-bar";

            if (
                index < activeBars &&
                classes[strength]
            ) {
                bar.classList.add(classes[strength]);
            }
        });
    }

    passwordInput.addEventListener(
        "input",
        updateStrength
    );

    updateStrength();

    // ======================================
    // LOGIN LOCKOUT COUNTDOWN
    // ======================================

    const banner = document.getElementById(
        "login-lock-banner"
    );

    const loginEmail = document.getElementById(
        "login-email"
    );

    const loginButton = document.getElementById(
        "sign-in-button"
    );

    const registerTab = document.getElementById(
        "tab-register"
    );

    const registerSwitch = document.querySelector(
        '#panel-login [data-switch="register"]'
    );

    const countdown = document.getElementById(
        "login-lock-count"
    );

    const lockedEmail = (
        banner.dataset.lockedEmail || ""
    ).trim().toLowerCase();

    const initialLockSeconds = Math.max(
        0,
        Number(banner.dataset.lockSeconds) || 0
    );

    const lockUntilMs =
        Date.now() + initialLockSeconds * 1000;

    let lockTimer = null;

    function refreshLock() {
        const remaining = Math.max(
            0,
            Math.ceil(
                (lockUntilMs - Date.now()) / 1000
            )
        );

        const currentEmail = (
            loginEmail.value || ""
        ).trim().toLowerCase();

        const sameEmail =
            currentEmail === "" ||
            currentEmail === lockedEmail;

        const shouldLock =
            sameEmail && remaining > 0;

        banner.hidden = !shouldLock;
        loginButton.disabled = shouldLock;

        if (registerTab) {
            registerTab.disabled = shouldLock;
        }

        if (registerSwitch) {
            registerSwitch.disabled = shouldLock;
        }

        countdown.textContent = String(remaining);

        if (
            remaining === 0 &&
            lockTimer !== null
        ) {
            clearInterval(lockTimer);
            lockTimer = null;
        }
    }

    loginEmail.value = "";

    window.addEventListener("pageshow", () => {
        loginEmail.value = "";
        refreshLock();
    });

    loginEmail.addEventListener(
        "input",
        refreshLock
    );

    if (initialLockSeconds > 0) {
        lockTimer = setInterval(
            refreshLock,
            250
        );
    }

    refreshLock();

    // ======================================
    // FIELD VALIDATION HELPERS
    // ======================================

    function errorElement(input, prefix) {
        return document.getElementById(
            prefix + input.name
        );
    }

    function setFieldError(input, message, prefix) {
        const id = prefix + input.name;

        const anchor =
            input.closest(".password-field") ||
            input.closest(".consent-row") ||
            input;

        let error = errorElement(input, prefix);

        if (!message) {
            if (error) error.remove();

            input.removeAttribute("aria-invalid");
            input.style.borderColor = "";

            const describedBy = (
                input.getAttribute("aria-describedby") || ""
            )
                .split(/\s+/)
                .filter(value => value && value !== id);

            if (describedBy.length) {
                input.setAttribute(
                    "aria-describedby",
                    describedBy.join(" ")
                );
            } else {
                input.removeAttribute("aria-describedby");
            }

            return true;
        }

        if (!error) {
            error = document.createElement("div");
            error.id = id;
            error.className = "atelier-field-error";
            error.setAttribute("role", "alert");

            anchor.insertAdjacentElement(
                "afterend",
                error
            );
        }

        error.textContent = message;

        input.setAttribute(
            "aria-invalid",
            "true"
        );

        input.style.borderColor = "#ac1f32";

        const describedBy = (
            input.getAttribute("aria-describedby") || ""
        ).split(/\s+/).filter(Boolean);

        if (!describedBy.includes(id)) {
            describedBy.push(id);
        }

        input.setAttribute(
            "aria-describedby",
            describedBy.join(" ")
        );

        return false;
    }

    // ======================================
    // CAPTCHA VALIDATION
    // ======================================

    function setCaptchaError(form, prefix, message) {
        const captcha = form.querySelector(
            ".atelier-recaptcha"
        );

        if (!captcha) return true;

        const id = prefix + "captcha";
        let error = document.getElementById(id);

        if (!message) {
            if (error) error.remove();
            return true;
        }

        if (!error) {
            error = document.createElement("div");
            error.id = id;
            error.className = "atelier-field-error";
            error.setAttribute("role", "alert");

            const anchor =
                captcha.closest(".atelier-captcha-section") ||
                captcha;

            anchor.insertAdjacentElement(
                "afterend",
                error
            );
        }

        error.textContent = message;
        return false;
    }

    function verifyCaptcha(form, prefix) {
        const captcha = form.querySelector(
            ".atelier-recaptcha"
        );

        if (!captcha) return true;

        let response = "";

        try {
            if (
                window.grecaptcha &&
                captcha.dataset.widgetId !== undefined
            ) {
                response = window.grecaptcha.getResponse(
                    Number(captcha.dataset.widgetId)
                );
            }
        } catch (_) {
            response = "";
        }

        return setCaptchaError(
            form,
            prefix,
            response
                ? ""
                : "Please complete the CAPTCHA verification."
        );
    }

    // ======================================
    // REGISTRATION CAPTCHA VERIFICATION
    // ======================================

    // Registration field validation and three-step
    // navigation are handled by login.html.
    // This handler only verifies the registration CAPTCHA.

    if (registrationForm) {
        registrationForm.addEventListener("submit", event => {
            if (event.defaultPrevented) return;

            if (!verifyCaptcha(
                registrationForm,
                "registration-error-"
            )) {
                event.preventDefault();

                const captcha =
                    registrationForm.querySelector(
                        ".atelier-recaptcha"
                    );

                if (captcha) {
                    captcha.scrollIntoView({
                        behavior: "smooth",
                        block: "center"
                    });
                }
            }
        });
    }

    // ======================================
    // LIVE USERNAME AVAILABILITY
    // ======================================

    const usernameField = document.getElementById(
        "register-username"
    );

    const usernameStatus = document.getElementById(
        "username-availability"
    );

    let usernameTimer;
    let usernameRequest = 0;

    usernameField.addEventListener("input", () => {
        const username = usernameField.value.trim();

        usernameStatus.textContent = "";

        clearTimeout(usernameTimer);

        const requestNumber = ++usernameRequest;

        if (
            !/^[A-Za-z][A-Za-z0-9]{5,19}$/.test(username)
        ) {
            return;
        }

        usernameTimer = setTimeout(async () => {
            try {
                const response = await fetch(
                    usernameField.dataset.checkUrl +
                        "?username=" +
                        encodeURIComponent(username),
                    {
                        credentials: "same-origin",
                        cache: "no-store"
                    }
                );

                if (!response.ok) return;

                const result = await response.json();

                if (
                    requestNumber !== usernameRequest ||
                    usernameField.value.trim() !== username
                ) {
                    return;
                }

                usernameStatus.textContent = result.message;

                usernameStatus.style.color =
                    result.available
                        ? "#285e46"
                        : "#ac1f32";

            } catch (_) {
                usernameStatus.textContent = "";
            }
        }, 300);
    });

    // ======================================
    // LOGIN VALIDATION
    // ======================================

    const loginForm = document.getElementById(
        "login-form"
    );

    const loginPassword = document.getElementById(
        "login-password"
    );

    function validateLoginEmail() {
        const value = loginEmail.value.trim();

        if (!value) {
            return setFieldError(
                loginEmail,
                "Username or email address is required.",
                "login-error-"
            );
        }

        if (value.includes("@")) {
            if (
                value.length > 120 ||
                !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)
            ) {
                return setFieldError(
                    loginEmail,
                    "Please enter a valid email address.",
                    "login-error-"
                );
            }
        } else if (
            !/^[A-Za-z][A-Za-z0-9]{5,19}$/.test(value)
        ) {
            return setFieldError(
                loginEmail,
                "Username must be 6–20 letters and digits, starting with a letter.",
                "login-error-"
            );
        }

        return setFieldError(
            loginEmail,
            "",
            "login-error-"
        );
    }

    function validateLoginPassword() {
        return setFieldError(
            loginPassword,
            loginPassword.value
                ? ""
                : "Password is required.",
            "login-error-"
        );
    }

    [
        [loginEmail, validateLoginEmail],
        [loginPassword, validateLoginPassword]
    ].forEach(([input, validate]) => {
        input.addEventListener("blur", validate);

        input.addEventListener("input", () => {
            if (
                errorElement(input, "login-error-")
            ) {
                validate();
            }
        });
    });

    // LOGIN SUBMISSION

    loginForm.addEventListener("submit", event => {
        const validEmail = validateLoginEmail();
        const validPassword = validateLoginPassword();

        const validCaptcha = verifyCaptcha(
            loginForm,
            "login-error-"
        );

        if (
            validEmail &&
            validPassword &&
            validCaptcha
        ) {
            return;
        }

        event.preventDefault();

        const firstInvalid = !validEmail
            ? loginEmail
            : !validPassword
                ? loginPassword
                : loginForm.querySelector(
                    ".atelier-recaptcha"
                );

        if (firstInvalid) {
            firstInvalid.scrollIntoView({
                behavior: "smooth",
                block: "center"
            });

            if (
                firstInvalid !== loginForm.querySelector(
                    ".atelier-recaptcha"
                )
            ) {
                firstInvalid.focus({
                    preventScroll: true
                });
            }
        }
    });

    // ======================================
    // DISPLAY FLASK LOGIN ERRORS
    // ======================================

    document.querySelectorAll(
        ".flash-stack .flash-message.flash-error"
    ).forEach(flash => {
        const message = flash.textContent
            .trim()
            .toLowerCase();

        if (
            message.includes("invalid username or password") ||
            message.includes("invalid email or password")
        ) {
            setFieldError(
                loginPassword,
                "Invalid username or password.",
                "login-error-"
            );

        } else if (message.includes("captcha")) {
            setCaptchaError(
                loginForm,
                "login-error-",
                flash.textContent.trim()
            );
        }
    });
})();
