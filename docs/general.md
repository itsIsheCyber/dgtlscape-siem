SIEM DOCUMENTATION

Functions & Their Important Parts

    views.py (THE MAIN FUNCTION OF THIS FILE IS TO DISPLAY/RENDER VISUAL DATA FOR THE )

        get_logs_with_fallback          ->  Works to get logs from my elasticsearch client and organises it for easy threat scanning later on. Takes important data such as source IP, timestamp, payload(message), the endpoint, user agent etc. Sends a warning if elasticsearch is off/unreachable. This function returns the data, and not a visual representation.

        get_logs            ->  gets

