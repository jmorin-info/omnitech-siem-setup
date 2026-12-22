"""The package updater talks to the local Graylog API over loopback, with the scheme server.conf declares."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from omni_update.stack import GRAYLOG_API


def test_graylog_api_default_uses_loopback_without_tls_name_mismatch():
    assert GRAYLOG_API == "http://127.0.0.1:9000/api"


def _conf(text):
    from update_fakes import FakeSystem
    system = FakeSystem()
    if text is not None:
        system.put("/etc/graylog/server/server.conf", text)
    return system
def test_api_url_follows_server_conf():
    from omni_update.stack import local_graylog_api
    assert local_graylog_api(_conf(None)) == "http://127.0.0.1:9000/api"
    assert local_graylog_api(_conf("http_bind_address = 127.0.0.1:9000\nhttp_enable_tls = true\n")) == "https://127.0.0.1:9000/api"
    assert local_graylog_api(_conf("http_bind_address = 0.0.0.0:9100\nhttp_enable_tls = false\n")) == "http://127.0.0.1:9100/api"
    assert local_graylog_api(_conf("http_bind_address = [::]:9000\n#http_enable_tls = true\n")) == "http://127.0.0.1:9000/api"
    assert local_graylog_api(_conf("http_bind_address = 192.0.2.10:9000\nhttp_enable_tls = true\n")) == "https://192.0.2.10:9000/api"
    assert local_graylog_api(_conf("nonsense\n")) == "http://127.0.0.1:9000/api"
def test_health_check_and_stack_upgrade_use_the_declared_scheme():
    from omni_update import status
    from omni_update.stack import StackUpgrade
    system = _conf("http_bind_address = 127.0.0.1:9000\nhttp_enable_tls = true\n")
    system.http["https://127.0.0.1:9000/api/system/lbstatus"] = (200, "ALIVE")
    items = {i["name"]: i for i in status.collect_health(system, "/opt/omni-siem/repository")["items"]}
    assert items["API Graylog"]["status"] == "ok"
    assert StackUpgrade(system, "graylog", "7.2.3-1").graylog_api == "https://127.0.0.1:9000/api"
    assert StackUpgrade(system, "graylog", "7.2.3-1", graylog_api="http://x:1/api/").graylog_api == "http://x:1/api"