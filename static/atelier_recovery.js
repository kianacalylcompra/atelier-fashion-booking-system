
/* ==========================================
   ATELIER STUDIO
   ACCOUNT RECOVERY INTERACTIONS

   Presentation and client validation only.
   Flask independently enforces security.

   Includes:
   - Password and answer visibility
   - Password strength indicator
   - Password confirmation
   - Security question validation
   - Recovery answer confirmation
   - Recovery lockout countdown
========================================== */

(function () {
    "use strict";

    // ======================================
    // SHOW / HIDE PASSWORD AND ANSWER FIELDS
    // ======================================

    document.querySelectorAll(
        "[data-reveal-target]"
    ).forEach(function (button) {

        button.addEventListener("click", function () {

            const input = document.getElementById(
                button.dataset.revealTarget
            );

            if (!input) return;

            const showing = input.type === "password";

            input.type = showing ? "text" : "password";

            button.textContent = showing ? "Hide" : "Show";

            button.setAttribute(
                "aria-label",
                showing
                    ? "Hide " + (input.dataset.revealName || "value")
                    : "Show " + (input.dataset.revealName || "value")
            );

            button.setAttribute(
                "aria-pressed",
                String(showing)
            );
        });
    });


    // ======================================
    // CHANGE PASSWORD FORM
    // ======================================

    const changeForm = document.getElementById(
        "change-password-form"
    );

    if (changeForm) {

        const passwordInput = document.getElementById(
            "new-password"
        );

        const confirmationInput = document.getElementById(
            "confirm-password"
        );

        const strengthLabel = document.getElementById(
            "password-strength-label"
        );

        const strengthContainer = document.getElementById(
            "password-strength-bars"
        );

        const bars = document.querySelectorAll(
            "#password-strength-bars .atelier-strength-bar"
        );

        const validationMessage = document.getElementById(
            "password-validation-message"
        );

        const matchHint = document.getElementById(
            "password-match-hint"
        );

        function getStrength(password) {

            if (password.length === 0) {
                return 0;
            }

            const validLength =
                password.length >= 8 &&
                password.length <= 64;

            const hasLowercase = /[a-z]/.test(password);
            const hasUppercase = /[A-Z]/.test(password);
            const hasNumber = /[0-9]/.test(password);
            const hasSymbol = /[^A-Za-z0-9]/.test(password);

            if (
                !validLength ||
                !hasLowercase ||
                !hasUppercase ||
                !hasNumber ||
                !hasSymbol
            ) {
                return 1;
            }

            return password.length >= 12 ? 3 : 2;
        }

        function updateStrength() {

            const strength = getStrength(
                passwordInput.value
            );

            const labels = [
                "—",
                "Weak",
                "Medium",
                "Strong"
            ];

            const colors = [
                "",
                "weak",
                "medium",
                "strong"
            ];

            strengthLabel.textContent = labels[strength];

            strengthContainer.setAttribute(
                "aria-valuenow",
                String(strength)
            );

            strengthContainer.setAttribute(
                "aria-valuetext",
                labels[strength]
            );

            bars.forEach(function (bar, index) {

                bar.className = "atelier-strength-bar";

                if (strength !== 0 && index < strength) {
                    bar.classList.add(colors[strength]);
                }
            });
        }

        function showError(message) {
            validationMessage.textContent = message;
            validationMessage.hidden = false;
        }

        function clearError() {
            validationMessage.textContent = "";
            validationMessage.hidden = true;
        }

        function updateMatchHint() {

            if (!matchHint) return;

            const confirmation = confirmationInput.value;

            if (!confirmation) {
                matchHint.hidden = true;
                matchHint.textContent = "";
                return;
            }

            const matches =
                passwordInput.value === confirmation;

            matchHint.hidden = false;
            matchHint.textContent = matches
                ? "Passwords match."
                : "Passwords do not match yet.";

            matchHint.className = matches
                ? "recovery-helper recovery-valid-hint"
                : "recovery-helper recovery-invalid-hint";
        }

        passwordInput.addEventListener(
            "input",
            function () {
                updateStrength();
                updateMatchHint();
                clearError();
            }
        );

        confirmationInput.addEventListener(
            "input",
            function () {
                updateMatchHint();
                clearError();
            }
        );

        changeForm.addEventListener(
            "submit",
            function (event) {

                clearError();

                const password = passwordInput.value;
                const confirmation = confirmationInput.value;

                if (getStrength(password) < 2) {

                    event.preventDefault();

                    showError(
                        "Weak passwords are not accepted. " +
                        "Use 8–64 characters with uppercase, " +
                        "lowercase, number, and symbol."
                    );

                    passwordInput.focus();
                    return;
                }

                if (password !== confirmation) {

                    event.preventDefault();

                    showError(
                        "Mismatch Password. " +
                        "Both password fields must match."
                    );

                    confirmationInput.focus();
                }
            }
        );

        updateStrength();
    }


    // ======================================
    // SECURITY QUESTIONS ENROLLMENT
    // ======================================

    const questionForm = document.getElementById(
        "question-setup-form"
    );

    if (questionForm) {

        const error = document.getElementById(
            "question-duplicates"
        );

        function verifyDistinctQuestions() {

            const values = [1, 2, 3].map(
                function (slot) {

                    const input = questionForm.elements.namedItem(
                        "security_question_" + slot
                    );

                    return input ? input.value : "";
                }
            );

            const filled = values.filter(Boolean);
            const unique = new Set(filled);

            const duplicate =
                unique.size !== filled.length;

            if (duplicate) {
                error.textContent =
                    "Please choose three different questions.";
                error.hidden = false;
                return false;
            }

            error.textContent = "";
            error.hidden = true;

            return filled.length === 3;
        }

        questionForm.querySelectorAll(
            'select[name^="security_question_"]'
        ).forEach(function (select) {

            select.addEventListener(
                "change",
                verifyDistinctQuestions
            );
        });

        questionForm.addEventListener(
            "submit",
            function (event) {

                if (!verifyDistinctQuestions()) {
                    event.preventDefault();

                    const selects = questionForm.querySelectorAll(
                        'select[name^="security_question_"]'
                    );

                    const seen = new Set();

                    for (const select of selects) {

                        if (
                            !select.value ||
                            seen.has(select.value)
                        ) {
                            select.focus();
                            break;
                        }

                        seen.add(select.value);
                    }
                }
            }
        );
    }


    // ======================================
    // RECOVERY SECURITY ANSWER CONFIRMATION
    // ======================================

    const recoveryAnswerForm = document.getElementById(
        "recovery-answer-form"
    );

    if (recoveryAnswerForm) {

        const answer = document.getElementById(
            "security-answer"
        );

        const confirmation = document.getElementById(
            "confirm-security-answer"
        );

        const error = document.getElementById(
            "recovery-answer-error"
        );

        function answersMatch() {
            return (
                answer.value.trim().toLowerCase() ===
                confirmation.value.trim().toLowerCase()
            );
        }

        function updateAnswerMessage() {

            if (!confirmation.value || answersMatch()) {
                error.hidden = true;
                error.textContent = "";
                return true;
            }

            error.hidden = false;
            error.textContent =
                "Both security answer fields must match.";

            return false;
        }

        answer.addEventListener(
            "input",
            updateAnswerMessage
        );

        confirmation.addEventListener(
            "input",
            updateAnswerMessage
        );

        recoveryAnswerForm.addEventListener(
            "submit",
            function (event) {

                if (!updateAnswerMessage()) {
                    event.preventDefault();
                    confirmation.focus();
                }
            }
        );
    }


    // ======================================
    // RECOVERY LOCKOUT COUNTDOWN
    // ======================================
    //
    // Detects a server-rendered recovery lockout
    // message containing a remaining-seconds value.
    //
    // Example:
    // "Account locked for 487 seconds."
    //
    // The display decreases automatically.
    //
    // IMPORTANT:
    // This is visual feedback only.
    // The backend remains authoritative.
    // ======================================

    function initializeRecoveryCountdown() {

        const lockoutWords =
            /\b(lock(?:ed|out)?|blocked|too many attempts|try again|retry|wait)\b/i;

        const secondsPattern =
            /(\d+)\s*(seconds?|secs?|s)\b/i;

        const candidates = document.querySelectorAll(
            [
                ".flash-message",
                ".recovery-alert",
                ".recovery-error",
                ".recovery-message",
                ".alert",
                "[role='alert']",
                "[data-recovery-lockout]"
            ].join(", ")
        );

        const initializedNodes = new WeakSet();

        candidates.forEach(function (container) {

            if (!lockoutWords.test(container.textContent || "")) {
                return;
            }

            const walker = document.createTreeWalker(
                container,
                NodeFilter.SHOW_TEXT
            );

            const textNodes = [];

            while (walker.nextNode()) {
                textNodes.push(walker.currentNode);
            }

            for (const node of textNodes) {

                if (initializedNodes.has(node)) {
                    continue;
                }

                const originalText = node.nodeValue || "";
                const match = secondsPattern.exec(originalText);

                if (!match) {
                    continue;
                }

                const initialSeconds = Number(match[1]);

                if (
                    !Number.isFinite(initialSeconds) ||
                    initialSeconds <= 0
                ) {
                    continue;
                }

                initializedNodes.add(node);

                const prefix = originalText.slice(
                    0,
                    match.index
                );

                const suffix = originalText.slice(
                    match.index + match[0].length
                );

                const shortUnit =
                    /^(s|sec|secs)$/i.test(match[2]);

                const startedAt = performance.now();

                function updateCountdown() {

                    const elapsedSeconds = Math.floor(
                        (performance.now() - startedAt) / 1000
                    );

                    const remaining = Math.max(
                        0,
                        initialSeconds - elapsedSeconds
                    );

                    const unit = shortUnit
                        ? match[2]
                        : remaining === 1
                            ? "second"
                            : "seconds";

                    node.nodeValue =
                        prefix +
                        remaining +
                        (shortUnit ? "" : " ") +
                        unit +
                        suffix;

                    return remaining;
                }

                updateCountdown();

                const interval = window.setInterval(
                    function () {

                        if (!node.isConnected) {
                            window.clearInterval(interval);
                            return;
                        }

                        const remaining = updateCountdown();

                        if (remaining === 0) {
                            window.clearInterval(interval);
                        }
                    },
                    250
                );

                break;
            }
        });
    }

    initializeRecoveryCountdown();

})();
