
/* ==========================================
   ATELIER STUDIO — DASHBOARD ENHANCEMENTS

   Shared Client and Admin Dashboard logic

   - Philippine-time greeting
   - Animated statistics
   - Upcoming appointment summaries
   - Appointment filters
   - Admin appointment search
   - Friendly appointment date/time display
   - Custom Atelier cancellation confirmation
========================================== */

(function () {
    "use strict";

    const dashboard = document.querySelector(".atelier-dashboard");

    if (!dashboard) {
        return;
    }

    const isClient = dashboard.classList.contains(
        "atelier-client-dashboard"
    );

    const isAdmin = dashboard.classList.contains(
        "atelier-admin-dashboard"
    );

    const timeZone = "Asia/Manila";


    // ======================================
    // PHILIPPINE DATE AND TIME
    // ======================================

    function phParts() {
        const parts = new Intl.DateTimeFormat("en-GB", {
            timeZone,
            year: "numeric",
            month: "2-digit",
            day: "2-digit",
            hour: "2-digit",
            minute: "2-digit",
            hourCycle: "h23"
        }).formatToParts(new Date());

        const result = {};

        parts.forEach(part => {
            if (part.type !== "literal") {
                result[part.type] = part.value;
            }
        });

        return result;
    }

    function nowInPhilippines() {
        try {
            const p = phParts();

            return {
                day: `${p.year}-${p.month}-${p.day}`,
                clock: `${p.hour}:${p.minute}`,
                hour: Number(p.hour)
            };
        } catch (error) {
            const d = new Date();

            const pad = number =>
                String(number).padStart(2, "0");

            return {
                day: `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`,
                clock: `${pad(d.getHours())}:${pad(d.getMinutes())}`,
                hour: d.getHours()
            };
        }
    }

    const phNow = nowInPhilippines();

    const currentKey = `${phNow.day} ${phNow.clock}`;


    // ======================================
    // PERSONALIZED GREETING
    // ======================================

    const greeting = dashboard.querySelector(
        "[data-atelier-greeting]"
    );

    if (greeting) {
        greeting.textContent =
            phNow.hour < 12
                ? "Good morning"
                : phNow.hour < 18
                    ? "Good afternoon"
                    : "Good evening";
    }


    // ======================================
    // DATE AND TIME DISPLAY HELPERS
    // ======================================

    function displayDate(iso) {
        if (!/^\d{4}-\d{2}-\d{2}$/.test(iso)) {
            return iso;
        }

        const [year, month, day] = iso
            .split("-")
            .map(Number);

        const test = new Date(
            Date.UTC(year, month - 1, day)
        );

        if (
            test.getUTCFullYear() !== year ||
            test.getUTCMonth() !== month - 1 ||
            test.getUTCDate() !== day
        ) {
            return iso;
        }

        return new Intl.DateTimeFormat("en-US", {
            timeZone: "UTC",
            year: "numeric",
            month: "long",
            day: "numeric"
        }).format(test);
    }

    function displayTime(hhmm) {
        if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(hhmm)) {
            return hhmm;
        }

        const [h, m] = hhmm
            .split(":")
            .map(Number);

        return `${h % 12 || 12}:${String(m).padStart(2, "0")} ${h < 12 ? "AM" : "PM"}`;
    }

    function parseKey(date, time) {
        if (
            !/^\d{4}-\d{2}-\d{2}$/.test(date) ||
            !/^([01]\d|2[0-3]):[0-5]\d$/.test(time)
        ) {
            return null;
        }

        return `${date} ${time}`;
    }


    // ======================================
    // ELEMENT HELPER
    // ======================================

    function makeElement(tag, className, text) {
        const element = document.createElement(tag);

        if (className) {
            element.className = className;
        }

        if (text !== undefined) {
            element.textContent = text;
        }

        return element;
    }


    // ======================================
    // STATISTIC CARD HELPER
    // ======================================

    function decorateCard(title, subtitle, value) {
        const card = makeElement(
            "div",
            "atelier-extra-summary"
        );

        const heading = makeElement(
            "span",
            "",
            title
        );

        const number = makeElement(
            "strong",
            "",
            String(value)
        );

        card.append(heading, number);

        if (subtitle) {
            card.append(
                makeElement("small", "", subtitle)
            );
        }

        return card;
    }


    // ======================================
    // APPOINTMENT FILTERS
    // ======================================

    function createFilters(labels, onChange) {
        const group = makeElement(
            "div",
            "atelier-view-filters"
        );

        group.setAttribute("role", "group");

        group.setAttribute(
            "aria-label",
            "Appointment view"
        );

        const buttons = new Map();

        labels.forEach(label => {
            const button = makeElement(
                "button",
                "",
                label
            );

            button.type = "button";

            button.setAttribute(
                "aria-pressed",
                "false"
            );

            button.addEventListener("click", () => {
                buttons.forEach((btn, key) => {
                    btn.setAttribute(
                        "aria-pressed",
                        String(key === label)
                    );
                });

                onChange(label);
            });

            buttons.set(label, button);

            group.append(button);
        });

        return {
            group,
            choose: label => buttons.get(label)?.click()
        };
    }


    // ======================================
    // NEXT APPOINTMENT CARD
    // ======================================

    function nextAppointmentCard(appointment, admin) {
        const section = makeElement(
            "section",
            "atelier-next-visit"
        );

        const kicker = makeElement(
            "span",
            "atelier-section-kicker",
            admin
                ? "NEXT STUDIO BOOKING"
                : "YOUR NEXT VISIT"
        );

        const heading = makeElement(
            "h2",
            "",
            appointment
                ? appointment.service
                : "No upcoming appointments"
        );

        section.append(kicker, heading);

        if (appointment) {
            section.append(
                makeElement(
                    "p",
                    "",
                    `${displayDate(appointment.date)} · ${displayTime(appointment.time)}`
                )
            );

            if (admin) {
                section.append(
                    makeElement(
                        "p",
                        "",
                        `Client: ${appointment.client}`
                    )
                );
            }

            section.append(
                makeElement(
                    "span",
                    "atelier-next-status",
                    appointment.status
                )
            );

        } else {
            section.append(
                makeElement(
                    "p",
                    "",
                    admin
                        ? "There are no future confirmed studio bookings."
                        : "Your next fitting is just a reservation away."
                )
            );
        }

        return section;
    }


    // ======================================
    // CLIENT DASHBOARD
    // ======================================

    if (isClient) {
        const articles = Array.from(
            dashboard.querySelectorAll(
                ".appointment-list .appointment-item"
            )
        );

        const items = articles.map(article => {
            const info = article.querySelector(
                ".appointment-info"
            );

            const dateLine = info?.querySelector(
                "p:not(.appointment-notes)"
            );

            const source = (
                dateLine?.textContent || ""
            ).trim();

            const match = source.match(
                /(\d{4}-\d{2}-\d{2})\s+at\s+([01]\d|2[0-3]):([0-5]\d)/
            );

            if (!match) {
                return {
                    article,
                    key: null
                };
            }

            const date = match[1];
            const time = `${match[2]}:${match[3]}`;

            const status = info
                ?.querySelector(".status-pill")
                ?.textContent.trim() || "";

            const service = info
                ?.querySelector("h3")
                ?.textContent.trim() || "Appointment";

            if (dateLine) {
                dateLine.textContent =
                    `${displayDate(date)} at ${displayTime(time)}`;
            }

            return {
                article,
                date,
                time,
                status,
                service,
                key: parseKey(date, time)
            };
        });


        // UPCOMING APPOINTMENTS

        const confirmedFuture = items
            .filter(item =>
                item.key &&
                item.key >= currentKey &&
                item.status.toLowerCase() === "confirmed"
            )
            .sort((a, b) =>
                a.key.localeCompare(b.key)
            );


        // UPCOMING COUNTER

        const actions = dashboard.querySelector(
            ".atelier-dashboard-actions"
        );

        if (actions) {
            actions.append(
                decorateCard(
                    "Upcoming visits",
                    "Confirmed future sessions",
                    confirmedFuture.length
                )
            );

            actions.classList.add(
                "atelier-actions-expanded"
            );
        }


        // NEXT VISIT

        const grid = dashboard.querySelector(
            ".dashboard-grid"
        );

        if (grid) {
            grid.before(
                nextAppointmentCard(
                    confirmedFuture[0],
                    false
                )
            );
        }


        // CLIENT FILTERS

        const listCard = dashboard.querySelector(
            ".appointments-card"
        );

        const list = listCard?.querySelector(
            ".appointment-list"
        );

        if (listCard && list) {
            const notice = makeElement(
                "p",
                "atelier-filter-empty",
                "No appointments match this view."
            );

            notice.hidden = true;

            const filters = createFilters(
                [
                    "Upcoming",
                    "Past",
                    "Cancelled",
                    "All"
                ],
                selected => {
                    let visible = 0;

                    items.forEach(item => {
                        const future =
                            item.key &&
                            item.key >= currentKey;

                        const status = (
                            item.status || ""
                        ).toLowerCase();

                        const match =
                            selected === "All" ||
                            (
                                selected === "Upcoming" &&
                                future &&
                                status === "confirmed"
                            ) ||
                            (
                                selected === "Past" &&
                                item.key &&
                                !future &&
                                status !== "cancelled"
                            ) ||
                            (
                                selected === "Cancelled" &&
                                status === "cancelled"
                            );

                        item.article.hidden = !match;

                        if (match) {
                            visible++;
                        }
                    });

                    notice.hidden = visible > 0;
                }
            );

            list.before(filters.group);
            list.after(notice);

            filters.choose("Upcoming");
        }


        // ==================================
        // BOOKING FORM DATE/TIME GUIDANCE
        // ==================================

        const dateInput = dashboard.querySelector(
            "#date"
        );

        const timeInput = dashboard.querySelector(
            "#time"
        );

        const bookingForm = dateInput?.closest(
            "form"
        );

        if (dateInput && timeInput && bookingForm) {
            dateInput.min = phNow.day;

            function checkLocalTime() {
                timeInput.setCustomValidity("");

                const live = nowInPhilippines();

                dateInput.min = live.day;

                if (
                    dateInput.value &&
                    dateInput.value < live.day
                ) {
                    dateInput.setCustomValidity(
                        "Choose today or a future date."
                    );
                } else {
                    dateInput.setCustomValidity("");
                }

                if (
                    dateInput.value === live.day &&
                    timeInput.value &&
                    timeInput.value <= live.clock
                ) {
                    timeInput.setCustomValidity(
                        "Choose a future appointment time."
                    );
                }
            }

            dateInput.addEventListener(
                "change",
                checkLocalTime
            );

            timeInput.addEventListener(
                "change",
                checkLocalTime
            );

            bookingForm.addEventListener(
                "submit",
                event => {
                    checkLocalTime();

                    if (!bookingForm.reportValidity()) {
                        event.preventDefault();
                    }
                }
            );
        }


        // ==================================
        // CUSTOM CANCELLATION CONFIRMATION
        // ==================================

        const cancelForms = dashboard.querySelectorAll(
            ".atelier-cancel-form"
        );

        if (cancelForms.length > 0) {
            const overlay = makeElement(
                "div",
                "atelier-cancel-overlay"
            );

            overlay.hidden = true;

            const modal = makeElement(
                "div",
                "atelier-cancel-modal"
            );

            modal.setAttribute(
                "role",
                "dialog"
            );

            modal.setAttribute(
                "aria-modal",
                "true"
            );

            modal.setAttribute(
                "aria-labelledby",
                "atelier-cancel-title"
            );

            modal.setAttribute(
                "aria-describedby",
                "atelier-cancel-description"
            );

            const iconBox = makeElement(
                "div",
                "atelier-cancel-modal-icon"
            );

            iconBox.setAttribute(
                "aria-hidden",
                "true"
            );

            iconBox.innerHTML = `
                <svg
                    viewBox="0 0 24 24"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="1.7"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                >
                    <rect
                        x="3"
                        y="5"
                        width="18"
                        height="16"
                        rx="2"
                    />
                    <path d="M7 3V7"/>
                    <path d="M17 3V7"/>
                    <path d="M3 10H21"/>
                    <path d="M9 14L15 18"/>
                    <path d="M15 14L9 18"/>
                </svg>
            `;

            const title = makeElement(
                "h2",
                "",
                "Cancel Appointment?"
            );

            title.id = "atelier-cancel-title";

            const description = makeElement(
                "p",
                "",
                "Are you sure you want to cancel this booking? This action cannot be undone."
            );

            description.id =
                "atelier-cancel-description";

            const actionsContainer = makeElement(
                "div",
                "atelier-cancel-modal-actions"
            );

            const keepButton = makeElement(
                "button",
                "atelier-modal-keep",
                "Keep Booking"
            );

            keepButton.type = "button";

            const confirmButton = makeElement(
                "button",
                "atelier-modal-confirm",
                "Yes, Cancel"
            );

            confirmButton.type = "button";

            actionsContainer.append(
                keepButton,
                confirmButton
            );

            modal.append(
                iconBox,
                title,
                description,
                actionsContainer
            );

            overlay.append(modal);

            document.body.append(overlay);

            let activeForm = null;
            let previousFocus = null;
            let isSubmitting = false;

            function closeModal() {
                if (isSubmitting) {
                    return;
                }

                overlay.hidden = true;

                document.body.classList.remove(
                    "atelier-modal-open"
                );

                activeForm = null;

                if (
                    previousFocus &&
                    typeof previousFocus.focus === "function"
                ) {
                    previousFocus.focus();
                }

                previousFocus = null;
            }

            function openModal(form) {
                if (isSubmitting) {
                    return;
                }

                activeForm = form;
                previousFocus =
                    document.activeElement;

                overlay.hidden = false;

                document.body.classList.add(
                    "atelier-modal-open"
                );

                keepButton.focus();
            }

            cancelForms.forEach(form => {
                // Remove the original browser confirm().
                form.removeAttribute("onsubmit");

                form.addEventListener(
                    "submit",
                    event => {
                        if (isSubmitting) {
                            event.preventDefault();
                            return;
                        }

                        event.preventDefault();
                        openModal(form);
                    }
                );
            });

            keepButton.addEventListener(
                "click",
                closeModal
            );

            confirmButton.addEventListener(
                "click",
                () => {
                    if (!activeForm || isSubmitting) {
                        return;
                    }

                    isSubmitting = true;

                    confirmButton.disabled = true;
                    keepButton.disabled = true;

                    confirmButton.textContent =
                        "Cancelling...";

                    // Submit the original CSRF-protected form
                    // directly without the former confirm().
                    HTMLFormElement.prototype.submit.call(
                        activeForm
                    );
                }
            );

            overlay.addEventListener(
                "click",
                event => {
                    if (event.target === overlay) {
                        closeModal();
                    }
                }
            );

            document.addEventListener(
                "keydown",
                event => {
                    if (overlay.hidden) {
                        return;
                    }

                    if (event.key === "Escape") {
                        event.preventDefault();
                        closeModal();
                    }

                    if (event.key === "Tab") {
                        const focusable = [
                            keepButton,
                            confirmButton
                        ];

                        const first = focusable[0];
                        const last = focusable[
                            focusable.length - 1
                        ];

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
                }
            );
        }
    }


    // ======================================
    // ADMIN DASHBOARD
    // ======================================

    if (isAdmin) {
        const rows = Array.from(
            dashboard.querySelectorAll(
                ".atelier-table tbody tr"
            )
        );

        const items = rows.map(row => {
            const cells = row.querySelectorAll("td");

            const date =
                cells[2]?.textContent.trim() || "";

            const time =
                cells[3]?.textContent.trim() || "";

            const status =
                cells[5]?.textContent.trim() || "";

            const service =
                cells[1]?.textContent.trim() || "";

            const client =
                cells[0]?.querySelector("strong")
                    ?.textContent.trim() || "";

            const email =
                cells[0]?.querySelector(".sub-cell")
                    ?.textContent.trim() || "";

            if (parseKey(date, time)) {
                cells[2].textContent =
                    displayDate(date);

                cells[3].textContent =
                    displayTime(time);
            }

            return {
                row,
                date,
                time,
                key: parseKey(date, time),
                status,
                service,
                client,
                email
            };
        });


        // TODAY'S CONFIRMED BOOKINGS

        const todayCount = items.filter(
            item =>
                item.date === phNow.day &&
                item.status.toLowerCase() === "confirmed"
        ).length;

        const statisticCards = dashboard.querySelectorAll(
            ".stats-grid .stat-card"
        );

        if (statisticCards.length >= 3) {
            const card = statisticCards[2];

            const title = card.querySelector(
                ".atelier-stat-head > span:first-child"
            );

            const number = card.querySelector(
                "strong"
            );

            const detail = card.querySelector(
                "small"
            );

            if (title) {
                title.textContent = "Today's Bookings";
            }

            if (number) {
                number.textContent = String(todayCount);
            }

            if (detail) {
                detail.textContent =
                    "Confirmed sessions today";
            }
        }


        // NEXT CONFIRMED STUDIO BOOKING

        const confirmedFuture = items
            .filter(item =>
                item.key &&
                item.key >= currentKey &&
                item.status.toLowerCase() === "confirmed"
            )
            .sort((a, b) =>
                a.key.localeCompare(b.key)
            );

        const statsGrid = dashboard.querySelector(
            ".stats-grid"
        );

        if (statsGrid) {
            statsGrid.after(
                nextAppointmentCard(
                    confirmedFuture[0],
                    true
                )
            );
        }


        // ADMIN SEARCH AND FILTERS

        const table = dashboard.querySelector(
            ".atelier-table"
        );

        if (table) {
            const toolbar = makeElement(
                "div",
                "atelier-schedule-tools"
            );

            const search = makeElement(
                "input",
                "atelier-dashboard-search"
            );

            search.type = "search";

            search.placeholder =
                "Search client, email, or service";

            search.setAttribute(
                "aria-label",
                "Search appointments"
            );

            const notice = makeElement(
                "p",
                "atelier-filter-empty",
                "No appointments match your search or filter."
            );

            notice.hidden = true;

            let activeFilter = "Today";

            function apply() {
                const query = search.value
                    .trim()
                    .toLowerCase();

                let visible = 0;

                items.forEach(item => {
                    const status = (
                        item.status || ""
                    ).toLowerCase();

                    const dateMatch =
                        activeFilter === "All" ||
                        (
                            activeFilter === "Today" &&
                            item.date === phNow.day &&
                            status === "confirmed"
                        ) ||
                        (
                            activeFilter === "Upcoming" &&
                            item.key &&
                            item.key >= currentKey &&
                            status === "confirmed"
                        ) ||
                        (
                            activeFilter === "Past" &&
                            item.key &&
                            item.key < currentKey &&
                            status !== "cancelled"
                        ) ||
                        (
                            activeFilter === "Cancelled" &&
                            status === "cancelled"
                        );

                    const searchMatch =
                        `${item.client} ${item.email} ${item.service}`
                            .toLowerCase()
                            .includes(query);

                    const show = Boolean(
                        dateMatch && searchMatch
                    );

                    item.row.hidden = !show;

                    if (show) {
                        visible++;
                    }
                });

                notice.hidden = visible > 0;
            }

            const filters = createFilters(
                [
                    "Today",
                    "Upcoming",
                    "Past",
                    "Cancelled",
                    "All"
                ],
                value => {
                    activeFilter = value;
                    apply();
                }
            );

            toolbar.append(
                search,
                filters.group
            );

            table.closest(
                ".table-responsive"
            )?.before(toolbar);

            table.closest(
                ".table-responsive"
            )?.after(notice);

            search.addEventListener(
                "input",
                apply
            );

            filters.choose("Today");
        }
    }


    // ======================================
    // ANIMATED STATISTICS
    // ======================================

    const reduceMotion = window.matchMedia(
        "(prefers-reduced-motion: reduce)"
    ).matches;

    const formatNumber = new Intl.NumberFormat(
        "en-PH"
    );

    dashboard.querySelectorAll(
        "[data-atelier-count]"
    ).forEach(element => {
        const text = element.textContent
            .trim()
            .replace(/,/g, "");

        if (!/^\d+$/.test(text)) {
            return;
        }

        const target = Number(text);

        if (
            !Number.isSafeInteger(target) ||
            target < 1 ||
            target > 1000000 ||
            reduceMotion
        ) {
            element.textContent =
                formatNumber.format(target);

            return;
        }

        let start = null;

        function frame(timestamp) {
            if (start === null) {
                start = timestamp;
            }

            const progress = Math.min(
                (timestamp - start) / 950,
                1
            );

            element.textContent = formatNumber.format(
                Math.round(
                    target *
                    (1 - Math.pow(1 - progress, 3))
                )
            );

            if (progress < 1) {
                requestAnimationFrame(frame);
            } else {
                element.textContent =
                    formatNumber.format(target);
            }
        }

        requestAnimationFrame(frame);
    });


    // ======================================
    // DASHBOARD ENHANCEMENT STYLES
    // ======================================

    const styles = document.createElement("style");

    styles.textContent = `
        .atelier-dashboard .atelier-actions-expanded {
            grid-template-columns: repeat(2, minmax(0, 1fr));
        }

        .atelier-dashboard .atelier-extra-summary {
            display: flex;
            flex-direction: column;
            justify-content: center;
            gap: 3px;
            min-height: 84px;
            padding: 14px 19px;
            border: 1px solid #eaded6;
            border-radius: 15px;
            background: #f8eeea;
        }

        .atelier-dashboard .atelier-extra-summary span {
            font-size: .78rem;
            font-weight: 700;
            color: #7a6265;
        }

        .atelier-dashboard .atelier-extra-summary strong {
            font: 600 2rem 'Playfair Display', Georgia, serif;
            color: #71454e;
        }

        .atelier-dashboard .atelier-extra-summary small {
            font-size: .71rem;
            color: #8d7a77;
        }

        .atelier-dashboard .atelier-next-visit {
            margin: 0 0 23px;
            padding: 24px 28px;
            border: 1px solid #eaded6;
            border-radius: 18px;
            background: #fffdfb;
            box-shadow: 0 7px 24px rgba(94, 60, 58, .045);
        }

        .atelier-dashboard .atelier-next-visit h2 {
            margin: 0 0 7px;
            font: 600 1.45rem 'Playfair Display', Georgia, serif;
            color: #5d3a45;
        }

        .atelier-dashboard .atelier-next-visit p {
            margin: 4px 0;
            color: #776e6a;
            font-size: .86rem;
        }

        .atelier-dashboard .atelier-next-status {
            display: inline-block;
            margin-top: 11px;
            padding: 5px 12px;
            border: 1px solid #cfe2d1;
            border-radius: 99px;
            background: #edf4ed;
            color: #52775d;
            font-size: .75rem;
            font-weight: 700;
        }

        .atelier-dashboard .atelier-view-filters {
            display: flex;
            flex-wrap: wrap;
            gap: 7px;
            margin: 15px 0;
        }

        .atelier-dashboard .atelier-view-filters button {
            padding: 9px 13px;
            border: 1px solid #e3d0ca;
            border-radius: 9px;
            background: #fffaf7;
            color: #71454e;
            font-size: .78rem;
            font-weight: 700;
            cursor: pointer;
        }

        .atelier-dashboard .atelier-view-filters button[aria-pressed="true"] {
            border-color: #71454e;
            background: #71454e;
            color: #fff;
        }

        .atelier-dashboard .atelier-filter-empty {
            margin: 14px 0;
            color: #776e6a;
            font-size: .83rem;
        }

        .atelier-dashboard .atelier-filter-empty[hidden],
        .atelier-dashboard .appointment-item[hidden],
        .atelier-dashboard .atelier-table tbody tr[hidden] {
            display: none !important;
        }

        .atelier-dashboard .atelier-schedule-tools {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            margin: 12px 0 18px;
        }

        .atelier-dashboard .atelier-dashboard-search {
            width: min(100%, 310px);
            padding: 11px 13px;
            border: 1px solid #e5d5cd;
            border-radius: 10px;
            background: #fffdfb;
            color: #5d3a45;
            font: inherit;
            font-size: .82rem;
        }

        .atelier-dashboard .atelier-dashboard-search:focus-visible,
        .atelier-dashboard .atelier-view-filters button:focus-visible {
            outline: 3px solid #a77578;
            outline-offset: 2px;
        }

        @media (max-width: 760px) {
            .atelier-dashboard .atelier-actions-expanded {
                grid-template-columns: 1fr;
            }

            .atelier-dashboard .atelier-next-visit {
                padding: 20px;
            }

            .atelier-dashboard .atelier-dashboard-search {
                width: 100%;
            }
        }


        /* ==================================
           CUSTOM CANCELLATION MODAL
        ================================== */

        body.atelier-modal-open {
            overflow: hidden;
        }

        .atelier-cancel-overlay {
            position: fixed;
            inset: 0;
            z-index: 99999;

            display: flex;
            align-items: center;
            justify-content: center;

            padding: 20px;

            background: rgba(39, 25, 32, .55);
            backdrop-filter: blur(5px);
            -webkit-backdrop-filter: blur(5px);

            animation: atelier-modal-fade .2s ease;
        }

        .atelier-cancel-overlay[hidden] {
            display: none !important;
        }

        .atelier-cancel-modal {
            width: 100%;
            max-width: 420px;

            padding: 34px 30px 29px;

            border: 1px solid #eaded6;
            border-radius: 22px;

            background: #fffdfb;

            box-shadow:
                0 24px 70px rgba(41, 22, 30, .24);

            text-align: center;

            animation: atelier-modal-enter .25s ease;
        }

        .atelier-cancel-modal-icon {
            display: grid;
            place-items: center;

            width: 70px;
            height: 70px;

            margin: 0 auto 20px;

            border-radius: 50%;

            background: #f7e9e9;
            color: #9c283e;
        }

        .atelier-cancel-modal-icon svg {
            width: 34px;
            height: 34px;
        }

        .atelier-cancel-modal h2 {
            margin: 0 0 12px;

            color: #633b46;

            font-family:
                'Playfair Display',
                Georgia,
                serif;

            font-size: 1.7rem;
            font-weight: 600;
        }

        .atelier-cancel-modal p {
            max-width: 330px;

            margin: 0 auto 26px;

            color: #806e70;

            font-size: .88rem;
            line-height: 1.75;
        }

        .atelier-cancel-modal-actions {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 11px;
        }

        .atelier-cancel-modal-actions button {
            min-height: 46px;

            padding: 11px 14px;

            border-radius: 11px;

            font: inherit;
            font-size: .81rem;
            font-weight: 700;

            cursor: pointer;

            transition:
                background-color .2s ease,
                transform .2s ease,
                box-shadow .2s ease;
        }

        .atelier-modal-keep {
            border: 1px solid #dfd0ca;
            background: #fffaf7;
            color: #71454e;
        }

        .atelier-modal-keep:hover {
            background: #f4e8e3;
        }

        .atelier-modal-confirm {
            border: 1px solid #71454e;
            background: #71454e;
            color: #ffffff;
        }

        .atelier-modal-confirm:hover {
            background: #58343d;

            box-shadow:
                0 7px 18px rgba(113, 69, 78, .2);
        }

        .atelier-cancel-modal-actions button:focus-visible {
            outline: 3px solid #a77578;
            outline-offset: 3px;
        }

        .atelier-cancel-modal-actions button:disabled {
            opacity: .65;
            cursor: not-allowed;
        }

        @keyframes atelier-modal-fade {
            from {
                opacity: 0;
            }

            to {
                opacity: 1;
            }
        }

        @keyframes atelier-modal-enter {
            from {
                opacity: 0;
                transform: translateY(12px) scale(.97);
            }

            to {
                opacity: 1;
                transform: translateY(0) scale(1);
            }
        }

        @media (max-width: 480px) {
            .atelier-cancel-modal {
                padding: 28px 20px 23px;
                border-radius: 18px;
            }

            .atelier-cancel-modal h2 {
                font-size: 1.5rem;
            }

            .atelier-cancel-modal-actions {
                gap: 8px;
            }
        }

        @media (prefers-reduced-motion: reduce) {
            .atelier-cancel-overlay,
            .atelier-cancel-modal {
                animation: none !important;
            }

            .atelier-cancel-modal-actions button {
                transition: none !important;
            }
        }
    `;

    document.head.append(styles);

})();
