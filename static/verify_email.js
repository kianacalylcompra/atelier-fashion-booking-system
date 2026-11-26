
/* ==========================================
   ATELIER STUDIO
   SHARED OTP RESEND COUNTDOWN
========================================== */

(function () {
    "use strict";

    const button = document.getElementById(
        "resend-otp-button"
    );

    const label = document.getElementById(
        "resend-otp-label"
    );

    if (!button || !label) {
        return;
    }

    const readyLabel =
        button.dataset.readyLabel ||
        "Resend verification code";

    const initialSeconds = Math.max(
        0,
        Number(button.dataset.cooldownSeconds) || 0
    );

    const meter = document.getElementById(
        "otp-resend-meter"
    );

    const meterFill = document.getElementById(
        "otp-resend-meter-fill"
    );

    const endAt =
        Date.now() + initialSeconds * 1000;

    let interval = null;

    function update() {

        const remaining = Math.max(
            0,
            Math.ceil((endAt - Date.now()) / 1000)
        );

        button.disabled = remaining > 0;

        label.textContent = remaining > 0
            ? "Resend code in " + remaining + "s"
            : readyLabel;

        if (meter && meterFill) {

            const progress = initialSeconds > 0
                ? remaining / initialSeconds
                : 0;

            meterFill.style.transform =
                "scaleX(" + progress + ")";

            meter.classList.toggle(
                "is-ready",
                remaining === 0
            );
        }

        if (remaining === 0 && interval !== null) {
            window.clearInterval(interval);
            interval = null;
        }
    }

    if (initialSeconds > 0) {
        interval = window.setInterval(update, 250);
    }

    document.addEventListener(
        "visibilitychange",
        function () {
            if (!document.hidden) {
                update();
            }
        }
    );

    window.addEventListener("pageshow", update);

    update();

})();
