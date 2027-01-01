"""설정 로드. 파일(soc.yaml)은 배포 경로·엔진 연결, 비밀값은 환경변수(secrets.env → systemd EnvironmentFile)."""
import copy
import os
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
VERSION = "1.5.0-rc1"

DEFAULTS = {
    "data_dir": str(ROOT / "var"),
    "log_dir": str(ROOT / "var" / "log"),
    "timezone": "Asia/Seoul",
    "product_inboxes": [],  # 관리자가 설치본 키·형식·전용 수신 디렉터리를 직접 지정한다
    "wazuh": {
        "logs_dir": "/var/ossec/logs",
        "api_url": "https://127.0.0.1:55000",
        "api_cert": "/etc/hacknyang-soc/wazuh-api.crt",  # 고정(pin)할 자체 서명 인증서
    },
    "web": {"host": "127.0.0.1", "port": 8443, "tls_cert": "", "tls_key": ""},
    "ingest": {"batch_lines": 1000, "poll_seconds": 1.0, "max_read_bytes": 8 * 1024 * 1024,
               "fts_tokenizer": "unicode61"},
    "retention": {"event_days": 7, "alert_days": 30},
    # 대응 대상에서 서버 측으로 차단되는 관리 경로 (Manager 자신, 게이트웨이, 운영자 PC 등)
    "protected": {"agents": ["000"], "ips": ["127.0.0.1"], "cidrs": []},
    "ai": {"provider": "none", "model": "", "timeout_seconds": 120, "max_events": 50,
           "base_url": "", "monitoring_min_level": 10, "monitoring_per_hour": 20,
           "cli_path": "", "allowed_hosts": []},  # 이 두 값은 soc.yaml에서만 설정(웹에서 변경 불가)
}


def _merge(base, over):
    out = dict(base)
    for k, v in (over or {}).items():
        out[k] = _merge(base[k], v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
    return out


def load(path=None):
    path = path or os.environ.get("HNSOC_CONFIG", "/etc/hacknyang-soc/soc.yaml")
    cfg = copy.deepcopy(DEFAULTS)
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            cfg = _merge(DEFAULTS, yaml.safe_load(f) or {})
    cfg["config_path"] = path
    cfg["events_db"] = os.path.join(cfg["data_dir"], "events.db")
    cfg["soc_db"] = os.path.join(cfg["data_dir"], "soc.db")
    return cfg


def secret(name, default=""):
    return os.environ.get(name, default)
