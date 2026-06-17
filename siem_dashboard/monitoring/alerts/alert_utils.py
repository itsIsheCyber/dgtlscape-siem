class Alert:
    def __init__(self, title, description, severity, log):
        self.title = title
        self.description = description
        self.severity = severity
        self.log = log

    def __repr__(self):
        return (
            f"<Alert(title={self.title!r}, severity={self.severity!r}, "
            f"description={self.description!r}, log={self.log!r})>"
        )
