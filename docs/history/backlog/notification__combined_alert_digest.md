# Notification: one combined alert mail per send cycle and recipient set instead of one mail per type (notification.mail.mode combined|per_type)

status: in_progress · target:

PO 2026-12-02 15:30 (verbatim, translated): "Backlog item. Send these backup deviation etc. alarm mails in bulk; there is no need to send a separate mail for each item." Alarm mails (backup failures, deviations and every other notification type) arrive as ONE combined mail per send cycle and recipient set, subject "<brand> - N alert(s): <type title> x a, ...", one section per type, most severe first; each type keeps its own watermark, advanced only when the mail that carried it was sent. Setting notification.mail.mode = combined (default) | per_type, V302, screen + CLI notifications-mail-mode, audited.
