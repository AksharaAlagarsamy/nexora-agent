"""
agent/notifier.py
------------------
Notifications disabled on agent side.
Server handles all notifications and popups.
"""


def send_push_notification(file_name="", file_path="", risk_score=0,
                            severity="", matched_rules=None,
                            os_user="", blocked=False):
    """Disabled on agent — server handles notifications."""
    pass


def send_behavior_notification(event_type="", title="", message="", os_user=""):
    """Disabled on agent — server handles notifications."""
    pass