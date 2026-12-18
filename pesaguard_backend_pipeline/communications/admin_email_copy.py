"""Account security messages for verified platform administrators only."""

from dataclasses import dataclass


@dataclass(frozen=True)
class AdminAccountEmailCopy:
    subject: str
    title: str
    lead: str
    next_step: str
    cta: str
    recovery: bool


ADMIN_ACCOUNT_EMAIL_COPY = {
    "password_changed": AdminAccountEmailCopy(
        "Your PesaGuard Admin password was changed", "Admin password changed",
        "The password for your PesaGuard Admin account was changed.",
        "If you made this change, no action is needed. Otherwise, start Admin password recovery and contact support@pesaguard.co.ke.",
        "Open Admin recovery", True,
    ),
    "new_device_sign_in": AdminAccountEmailCopy(
        "New sign-in to PesaGuard Admin", "New Admin sign-in",
        "Someone completed a sign-in to your Admin account from a new device or location.",
        "If you recognize the sign-in, no action is needed. Otherwise, start Admin password recovery and contact support@pesaguard.co.ke.",
        "Secure my Admin account", True,
    ),
    "suspicious_sign_in": AdminAccountEmailCopy(
        "Unusual sign-in activity for your PesaGuard Admin account", "Unusual Admin sign-in activity",
        "PesaGuard flagged unusual activity for your Admin account. This does not confirm that anyone signed in.",
        "If you do not recognize the activity, request an Admin password reset and report the alert to support@pesaguard.co.ke.",
        "Start Admin password recovery", True,
    ),
    "mfa_enabled": AdminAccountEmailCopy(
        "Two-factor authentication enabled for your PesaGuard Admin account", "Admin two-factor authentication enabled",
        "Two-factor authentication is now enabled for your Admin account.",
        "Keep your authenticator available and store your recovery codes somewhere private. You may need them on your next sign-in.",
        "Open PesaGuard Admin", False,
    ),
    "mfa_disabled": AdminAccountEmailCopy(
        "Two-factor authentication disabled for your PesaGuard Admin account", "Admin two-factor authentication disabled",
        "Two-factor authentication was disabled for your Admin account.",
        "If you did not authorize this change, start Admin password recovery and contact support@pesaguard.co.ke for help restoring protection.",
        "Recover Admin access", True,
    ),
    "account_email_changed": AdminAccountEmailCopy(
        "Your PesaGuard Admin sign-in email changed", "Admin sign-in email changed",
        "The verified email address for your Admin account changed.",
        "If you did not authorize this change, start Admin password recovery and contact support@pesaguard.co.ke.",
        "Open Admin recovery", True,
    ),
    "account_suspended": AdminAccountEmailCopy(
        "Your PesaGuard Admin account was suspended", "Admin access suspended",
        "Your Admin account is suspended. You cannot sign in while this restriction is in place.",
        "Contact support@pesaguard.co.ke and include the reference from this email if you believe the restriction is a mistake.",
        "Open PesaGuard Admin", False,
    ),
    "account_restored": AdminAccountEmailCopy(
        "Your PesaGuard Admin access was restored", "Admin access restored",
        "The restriction on your Admin account was lifted.",
        "Sign in through PesaGuard Admin. Have your authenticator available to complete verification.",
        "Sign in to PesaGuard Admin", False,
    ),
}
