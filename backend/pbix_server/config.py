from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    db_path: Path
    cdr_csv_path: Path
    cdr_csv_timezone: str
    recordings_dir: Path
    asterisk_dir: Path
    pjsip_custom_path: Path
    backup_dir: Path
    ami_host: str
    ami_port: int
    ami_username: str
    ami_password: str
    admin_username: str
    admin_password: str
    demo_mode: bool
    session_secret: str
    secret_key: str
    hook_token: str
    config_write_enabled: bool
    endpoint_create_enabled: bool
    live_actions_enabled: bool
    sms_send_enabled: bool
    reload_enabled: bool
    public_ip: str
    private_ip: str
    vpn_ip: str
    local_subnets: list[str]
    public_base_url: str
    webhook_url: str
    webhook_token: str
    session_cookie_secure: bool

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            db_path=Path(os.getenv("PBIX_DB_PATH", "./data/pbix_dashboard.db")),
            cdr_csv_path=Path(os.getenv("PBIX_CDR_CSV_PATH", "/var/log/asterisk/cdr-csv/Master.csv")),
            cdr_csv_timezone=os.getenv("PBIX_CDR_CSV_TIMEZONE", "local").strip().lower(),
            recordings_dir=Path(os.getenv("PBIX_RECORDINGS_DIR", "/var/spool/asterisk/monitor")),
            asterisk_dir=Path(os.getenv("ASTERISK_CONFIG_DIR", "/etc/asterisk")),
            pjsip_custom_path=Path(os.getenv("PBIX_PJSIP_CUSTOM_PATH", "/etc/asterisk/pjsip_users_custom.conf")),
            backup_dir=Path(os.getenv("ASTERISK_BACKUP_DIR", "/var/backups/asterisk-dashboard")),
            ami_host=os.getenv("AMI_HOST", "127.0.0.1"),
            ami_port=int(os.getenv("AMI_PORT", "5038")),
            ami_username=os.getenv("AMI_USERNAME", ""),
            ami_password=os.getenv("AMI_PASSWORD", ""),
            admin_username=os.getenv("PBIX_ADMIN_USERNAME", ""),
            admin_password=os.getenv("PBIX_ADMIN_PASSWORD", ""),
            demo_mode=_bool("PBIX_DEMO_MODE"),
            session_secret=os.getenv("PBIX_SESSION_SECRET", ""),
            secret_key=os.getenv("PBIX_SECRET_KEY", ""),
            hook_token=os.getenv("PBIX_HOOK_TOKEN", ""),
            config_write_enabled=_bool("PBIX_CONFIG_WRITE_ENABLED"),
            endpoint_create_enabled=_bool("PBIX_ENDPOINT_CREATE_ENABLED"),
            live_actions_enabled=_bool("PBIX_LIVE_ACTIONS_ENABLED"),
            sms_send_enabled=_bool("PBIX_SMS_SEND_ENABLED"),
            reload_enabled=_bool("PBIX_RELOAD_ENABLED"),
            public_ip=os.getenv("PBIX_PUBLIC_IP", "").strip(),
            private_ip=os.getenv("PBIX_PRIVATE_IP", "").strip(),
            vpn_ip=os.getenv("PBIX_VPN_IP", "").strip(),
            local_subnets=[
                subnet.strip()
                for subnet in os.getenv("PBIX_LOCAL_SUBNETS", "").split(",")
                if subnet.strip()
            ],
            public_base_url=os.getenv("PBIX_PUBLIC_BASE_URL", "http://127.0.0.1:8000"),
            webhook_url=os.getenv("PBIX_OUTBOUND_WEBHOOK_URL", ""),
            webhook_token=os.getenv("PBIX_OUTBOUND_WEBHOOK_TOKEN", ""),
            session_cookie_secure=_bool("PBIX_SESSION_COOKIE_SECURE"),
        )
