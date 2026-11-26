
/* ==========================================
   ATELIER STUDIO
   SECURITY MONITORING INTERACTIONS

   Read-only dashboard
   Refresh interval: 60 seconds
   No security enforcement changes
========================================== */

(function () {
    "use strict";

    const root = document.getElementById(
        "monitoring-root"
    );

    if (!root) {
        return;
    }

    const updated = document.getElementById(
        "monitor-updated"
    );

    const chart = document.getElementById(
        "monitor-hourly-chart"
    );

    const ipBody = document.getElementById(
        "monitor-ip-body"
    );

    const flagPanel = document.getElementById(
        "monitor-flags"
    );

    const eventBody = document.getElementById(
        "monitor-event-body"
    );

    const endpoint = root.dataset.endpoint;

    const REFRESH_INTERVAL = 60000;

    let refreshing = false;
    let unauthorized = false;
    let lastRefreshAttempt = Date.now();


    // ======================================
    // SAFE ELEMENT CREATION
    // ======================================

    function element(tag, value, className) {

        const node = document.createElement(tag);

        if (value !== undefined && value !== null) {
            node.textContent = String(value);
        }

        if (className) {
            node.className = className;
        }

        return node;
    }

    function emptyRow(columns, message) {

        const tr = element("tr");

        const td = element(
            "td",
            message,
            "monitor-empty"
        );

        td.colSpan = columns;
        tr.appendChild(td);

        return tr;
    }

    function statusPill(text, type) {

        let className = "monitor-pill";

        if (type === "bad") {
            className += " bad";
        } else if (type === "warning") {
            className += " warning";
        }

        return element(
            "span",
            text,
            className
        );
    }


    // ======================================
    // HOURLY CHART HEIGHTS
    // ======================================

    function clampHeight(value) {

        const number = Number(value);

        if (!Number.isFinite(number)) {
            return 4;
        }

        return Math.max(
            4,
            Math.min(100, number)
        );
    }

    function initializeChart() {

        if (!chart) {
            return;
        }

        chart.querySelectorAll(
            ".monitor-hour-bar[data-height]"
        ).forEach(function (bar) {

            bar.style.height =
                clampHeight(bar.dataset.height) + "%";
        });
    }


    // ======================================
    // DISPLAY HOURLY FAILED LOGINS
    // ======================================

    function showChart(hours) {

        if (!chart) {
            return;
        }

        chart.replaceChildren();

        if (!Array.isArray(hours)) {
            return;
        }

        for (const item of hours) {

            const column = element(
                "div",
                undefined,
                "monitor-hour"
            );

            const label = String(
                item.label ?? ""
            );

            const count = Number(
                item.count ?? 0
            );

            column.title =
                label + ": " + count + " failures";


            const countLabel = element(
                "span",
                count > 0 ? count : "",
                "monitor-hour-count"
            );

            column.appendChild(countLabel);


            const bar = element(
                "div",
                undefined,
                "monitor-hour-bar"
            );

            bar.style.height =
                clampHeight(item.height) + "%";

            column.appendChild(bar);


            const hourLabel = element(
                "span",
                item.short ?? "",
                "monitor-hour-label"
            );

            column.appendChild(hourLabel);

            chart.appendChild(column);
        }
    }


    // ======================================
    // DISPLAY TOP FAILED-LOGIN IPs
    // ======================================

    function showIPs(ips) {

        if (!ipBody) {
            return;
        }

        ipBody.replaceChildren();

        if (!Array.isArray(ips) || ips.length === 0) {

            ipBody.appendChild(
                emptyRow(
                    3,
                    "No failed logins recorded."
                )
            );

            return;
        }

        for (const item of ips) {

            const row = element("tr");

            row.appendChild(
                element(
                    "td",
                    item.ip ?? "",
                    "monitor-ip"
                )
            );

            row.appendChild(
                element(
                    "td",
                    item.attempts ?? 0
                )
            );


            const statusCell = element("td");

            const blocked = Boolean(
                item.blocked
            );

            statusCell.appendChild(
                statusPill(
                    blocked ? "Blocked" : "Not blocked",
                    blocked ? "bad" : ""
                )
            );

            row.appendChild(statusCell);
            ipBody.appendChild(row);
        }
    }


    // ======================================
    // DISPLAY MONITORING FLAGS
    // ======================================

    function showFlags(flags) {

        if (!flagPanel) {
            return;
        }

        flagPanel.replaceChildren();

        if (
            !Array.isArray(flags) ||
            flags.length === 0
        ) {

            flagPanel.appendChild(
                element(
                    "p",
                    "No monitoring flags yet. " +
                    "Flags will appear after the " +
                    "monitoring script is run.",
                    "monitor-empty"
                )
            );

            return;
        }


        for (const flag of flags) {

            const row = element(
                "div",
                undefined,
                "monitor-flag"
            );

            const header = element(
                "div",
                undefined,
                "monitor-inline"
            );


            const title = element(
                "strong",
                String(flag.pattern ?? "") +
                " — " +
                String(flag.target ?? "")
            );

            header.appendChild(title);


            const severity = String(
                flag.severity ?? ""
            );

            const severityType =
                severity === "HIGH"
                    ? "bad"
                    : severity === "MEDIUM"
                        ? "warning"
                        : "";

            header.appendChild(
                statusPill(
                    severity,
                    severityType
                )
            );

            row.appendChild(header);


            row.appendChild(
                element(
                    "div",
                    flag.description ?? ""
                )
            );


            row.appendChild(
                element(
                    "small",
                    flag.day ?? ""
                )
            );

            flagPanel.appendChild(row);
        }
    }


    // ======================================
    // DISPLAY RECENT SECURITY EVENTS
    // ======================================

    function showEvents(events) {

        if (!eventBody) {
            return;
        }

        eventBody.replaceChildren();

        if (
            !Array.isArray(events) ||
            events.length === 0
        ) {

            eventBody.appendChild(
                emptyRow(
                    7,
                    "No matching security events."
                )
            );

            return;
        }


        for (const item of events) {

            const row = element("tr");

            const fields = [
                "time",
                "event",
                "username",
                "ip",
                "browser"
            ];

            for (const field of fields) {

                row.appendChild(
                    element(
                        "td",
                        item[field] ?? "",
                        field === "browser"
                            ? "monitor-ua"
                            : field === "ip"
                                ? "monitor-ip"
                                : ""
                    )
                );
            }


            const resultCell = element("td");

            const success = Boolean(
                item.success
            );

            resultCell.appendChild(
                statusPill(
                    success ? "Success" : "Failed",
                    success ? "" : "bad"
                )
            );

            row.appendChild(resultCell);


            row.appendChild(
                element(
                    "td",
                    item.details ?? ""
                )
            );

            eventBody.appendChild(row);
        }
    }


    // ======================================
    // UPDATE SUMMARY STATISTICS
    // ======================================

    function showStats(stats) {

        if (!stats || typeof stats !== "object") {
            return;
        }

        root.querySelectorAll(
            "[data-stat]"
        ).forEach(function (node) {

            const key = node.dataset.stat;

            if (
                Object.prototype.hasOwnProperty.call(
                    stats,
                    key
                )
            ) {

                node.textContent =
                    String(stats[key]);
            }
        });
    }


    // ======================================
    // CLEAR SENSITIVE DISPLAYED DATA
    // ======================================

    function clearSensitiveData() {

        root.querySelectorAll(
            "[data-stat]"
        ).forEach(function (node) {

            node.textContent = "—";
        });

        if (chart) {
            chart.replaceChildren();
        }

        if (ipBody) {
            ipBody.replaceChildren();
        }

        if (flagPanel) {
            flagPanel.replaceChildren();
        }

        if (eventBody) {
            eventBody.replaceChildren();
        }
    }


    // ======================================
    // UPDATE LAST-REFRESH STATUS
    // ======================================

    function showUpdated(message, state) {

        if (!updated) {
            return;
        }

        updated.textContent = message;

        const indicator = document.getElementById(
            "monitor-updated-dot"
        );

        if (!indicator) {
            return;
        }

        if (state === "error") {
            indicator.style.background = "#b45a61";

        } else if (state === "warning") {
            indicator.style.background = "#bf893b";

        } else {
            indicator.style.background = "#52775d";
        }
    }


    // ======================================
    // HANDLE ACCESS LOSS
    // ======================================

    function handleUnauthorized() {

        unauthorized = true;

        clearSensitiveData();

        showUpdated(
            "Session expired or access denied. " +
            "Sign in again.",
            "error"
        );
    }


    // ======================================
    // FETCH LATEST SECURITY SNAPSHOT
    // ======================================

    async function refresh() {

        if (
            refreshing ||
            unauthorized ||
            !endpoint
        ) {
            return;
        }

        refreshing = true;
        lastRefreshAttempt = Date.now();

        try {

            const url =
                endpoint + window.location.search;

            const response = await fetch(
                url,
                {
                    credentials: "same-origin",
                    cache: "no-store",

                    headers: {
                        "Accept": "application/json"
                    }
                }
            );


            // Existing authorization handling.

            if (
                response.status === 401 ||
                response.status === 403
            ) {

                handleUnauthorized();
                return;
            }


            if (!response.ok) {

                throw new Error(
                    "Unable to refresh security data"
                );
            }


            // A login-page redirect is not a valid
            // security-monitoring JSON response.

            const contentType =
                response.headers.get("content-type") || "";

            if (
                response.redirected &&
                !contentType.includes("application/json")
            ) {

                handleUnauthorized();
                return;
            }

            if (!contentType.includes("application/json")) {

                throw new Error(
                    "Security endpoint did not return JSON"
                );
            }


            const result = await response.json();


            // Require the expected snapshot shape
            // before replacing displayed data.

            if (
                !result ||
                typeof result.stats !== "object" ||
                !Array.isArray(result.hourly) ||
                !Array.isArray(result.top_ips) ||
                !Array.isArray(result.flags) ||
                !Array.isArray(result.events)
            ) {

                throw new Error(
                    "Invalid monitoring snapshot"
                );
            }


            // Update from actual Flask data.

            showStats(result.stats);

            showChart(result.hourly);

            showIPs(result.top_ips);

            showFlags(result.flags);

            showEvents(result.events);


            showUpdated(
                "Updated: " +
                String(result.generated_at ?? "—"),
                "success"
            );


        } catch (error) {

            if (!unauthorized) {

                showUpdated(
                    "Auto-refresh unavailable; " +
                    "existing data may be outdated.",
                    "warning"
                );
            }

        } finally {

            refreshing = false;
        }
    }


    // ======================================
    // INITIALIZE THE SERVER-RENDERED CHART
    // ======================================

    initializeChart();


    // ======================================
    // AUTO-REFRESH EVERY 60 SECONDS
    // ======================================

    window.setInterval(function () {

        if (!document.hidden) {
            refresh();
        }

    }, REFRESH_INTERVAL);


    // Refresh on return to a previously hidden
    // page if the last check is old enough.

    document.addEventListener(
        "visibilitychange",
        function () {

            if (
                !document.hidden &&
                Date.now() - lastRefreshAttempt
                    >= REFRESH_INTERVAL
            ) {

                refresh();
            }
        }
    );

})();
