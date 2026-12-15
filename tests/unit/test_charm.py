"""Unit tests for helpers and actions in `src/charm.py`."""

import io
import os
import tarfile
import tempfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from email.message import Message
from types import SimpleNamespace
from typing import Any, List, Optional
from unittest import mock
from urllib.error import HTTPError, URLError

import pytest
import pylxd
import yaml
from charm import LxdCharm
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from ops.model import ActiveStatus, BlockedStatus, MaintenanceStatus

SERVER_CRT = "/var/snap/lxd/common/lxd/server.crt"
CLUSTER_CRT = "/var/snap/lxd/common/lxd/cluster.crt"


class _Bag:
    """Stand-in for the unit or application that owns a relation data bag."""

    def __init__(self, name: str):
        """Store the name used in log messages."""
        self.name = name


class _FakeCharm(LxdCharm):
    """Charm with the ops framework bypassed so methods run on plain attributes."""

    config: Any = None
    model: Any = None
    unit: Any = None
    app: Any = None
    peers: Any = None
    _stored: Any = None

    def __init__(self, **attrs):
        """Set the attributes the tested methods read."""
        for name, value in attrs.items():
            setattr(self, name, value)


def _event(**params):
    """Return an action event with the given params."""
    return SimpleNamespace(params=params, fail=mock.Mock(), set_results=mock.Mock())


def _self_signed_pem(dns_names: Optional[List[str]] = None) -> str:
    """Return a self-signed certificate, with a DNS SAN extension if `dns_names` is set."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lxd")])
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
    )
    if dns_names is not None:
        san = x509.SubjectAlternativeName([x509.DNSName(n) for n in dns_names])
        builder = builder.add_extension(san, critical=False)
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _charm_with_spaces(spaces, *, listen_metrics=False, https_port=8443, metrics_port=9100):
    """Return a charm whose network spaces map to the given addresses."""
    return _FakeCharm(
        config={"lxd-listen-metrics": listen_metrics},
        _stored=SimpleNamespace(
            config={
                "lxd-listen-metrics": listen_metrics,
                "lxd-https-port": https_port,
                "lxd-metrics-port": metrics_port,
            }
        ),
        juju_space_get_address=lambda name, require_ipv4=False: spaces.get(name, ""),
    )


def _charm_with_addresses(addresses):
    """Return a charm whose network binding reports the given ingress addresses."""
    binding = SimpleNamespace(network=SimpleNamespace(ingress_addresses=addresses))
    return _FakeCharm(model=SimpleNamespace(get_binding=lambda name: binding))


@pytest.fixture
def peer_charm():
    """Return a charm whose cluster relation has an empty data bag per unit and app."""
    return _FakeCharm(
        peers=SimpleNamespace(data=defaultdict(dict)),
        unit=_Bag("lxd/0"),
        app=_Bag("lxd"),
    )


@pytest.mark.parametrize(
    ("method", "empty"),
    [("get_peer_data_dict", {}), ("get_peer_data_list", []), ("get_peer_data_str", "")],
)
def test_peer_getters_return_empty_without_relation(method, empty):
    """Peer getters return an empty value when there is no cluster relation."""
    charm = _FakeCharm(peers=None)

    assert getattr(charm, method)(_Bag("lxd/0"), "key") == empty


def test_get_peer_data_dict_returns_stored_dict(peer_charm):
    """A JSON object stored in the bag is returned as a dict."""
    peer_charm.peers.data[peer_charm.app]["members"] = '{"lxd/0":"host-0"}'

    assert peer_charm.get_peer_data_dict(peer_charm.app, "members") == {"lxd/0": "host-0"}


@pytest.mark.parametrize("raw", ['["lxd/0"]', '"lxd/0"', "1"])
def test_get_peer_data_dict_rejects_non_dict(peer_charm, raw):
    """A JSON value that is not an object yields an empty dict."""
    peer_charm.peers.data[peer_charm.app]["members"] = raw

    assert peer_charm.get_peer_data_dict(peer_charm.app, "members") == {}


def test_get_peer_data_list_returns_stored_list(peer_charm):
    """A JSON array stored in the bag is returned as a list."""
    peer_charm.peers.data[peer_charm.app]["member_config"] = '[{"key":"source"}]'

    assert peer_charm.get_peer_data_list(peer_charm.app, "member_config") == [{"key": "source"}]


def test_get_peer_data_list_rejects_non_list(peer_charm):
    """A JSON value that is not an array yields an empty list."""
    peer_charm.peers.data[peer_charm.app]["member_config"] = '{"key":"source"}'

    assert peer_charm.get_peer_data_list(peer_charm.app, "member_config") == []


def test_pop_peer_data_str_removes_value(peer_charm):
    """Popping a key returns its value and removes it from the bag."""
    peer_charm.peers.data[peer_charm.app]["lxd/1"] = "token"

    assert peer_charm.pop_peer_data_str(peer_charm.app, "lxd/1") == "token"
    assert "lxd/1" not in peer_charm.peers.data[peer_charm.app]


def test_set_peer_data_dict_writes_compact_sorted_json(peer_charm):
    """A changed dict is written as compact JSON with sorted keys."""
    peer_charm.set_peer_data_dict(peer_charm.app, "members", {"lxd/1": "b", "lxd/0": "a"})

    assert peer_charm.peers.data[peer_charm.app]["members"] == '{"lxd/0":"a","lxd/1":"b"}'


def test_set_peer_data_dict_skips_unchanged_value(peer_charm):
    """An unchanged dict is not rewritten, so a non-canonical stored form is kept."""
    peer_charm.peers.data[peer_charm.app]["members"] = '{ "lxd/0": "a" }'

    peer_charm.set_peer_data_dict(peer_charm.app, "members", {"lxd/0": "a"})

    assert peer_charm.peers.data[peer_charm.app]["members"] == '{ "lxd/0": "a" }'


def test_set_peer_data_str_updates_value(peer_charm):
    """A string is stored in the bag."""
    peer_charm.set_peer_data_str(peer_charm.unit, "hostname", "node-1")

    assert peer_charm.peers.data[peer_charm.unit]["hostname"] == "node-1"


@pytest.mark.parametrize(("version", "supported"), [("1.0", True), ("2.0", False), ("", False)])
def test_is_peer_data_version_supported(peer_charm, version, supported):
    """Only version 1.0 of the peer data format is supported."""
    peer_charm.peers.data[peer_charm.unit]["version"] = version

    assert peer_charm.is_peer_data_version_supported(peer_charm.unit) is supported


def test_config_changed_reports_new_and_modified_keys_only():
    """Keys that are new or differ from the stored config are reported."""
    charm = _FakeCharm(
        config={"mode": "cluster", "snap-channel": "5.21/stable", "sysctl-tuning": True},
        _stored=SimpleNamespace(config={"mode": "cluster", "sysctl-tuning": False}),
    )

    assert charm.config_changed() == {"snap-channel": "5.21/stable", "sysctl-tuning": True}


def test_config_changed_applies_all_changed_categories():
    """Apply every category included in a single configuration event."""
    config = {
        "snap-channel": "5.21/stable",
        "sysctl-tuning": True,
        "kernel-hardening": True,
        "snap-config-foo": True,
        "lxd-listen-https": True,
        "lxd-listen-metrics": True,
    }
    stored = SimpleNamespace(
        config={}, addresses={}, reboot_required="false", lxd_initialized=False
    )
    charm = _FakeCharm(
        config=config,
        _stored=stored,
        model=SimpleNamespace(relations={"https": []}),
        juju_space_get_address=mock.Mock(return_value="192.0.2.1"),
        lxd_set_address=mock.Mock(return_value=True),
        juju_set_proxy=mock.Mock(),
        unit=mock.Mock(is_leader=mock.Mock(return_value=True)),
        _update_metrics_target=mock.Mock(),
        _update_metrics_endpoint_app_data=mock.Mock(),
        lxd_update_prometheus_manual_scrape_job=mock.Mock(),
        config_is_valid=mock.Mock(return_value=True),
        system_clear_reboot_required=mock.Mock(),
        unit_active=mock.Mock(),
    )
    for method, keys in (
        ("snap_install_lxd", ["snap-channel"]),
        ("kernel_sysctl", ["sysctl-tuning"]),
        ("kernel_hardening", ["kernel-hardening"]),
        ("snap_config_set", ["snap-config-foo"]),
    ):
        setattr(
            charm,
            method,
            mock.Mock(
                side_effect=lambda keys=keys: stored.config.update(
                    {key: config[key] for key in keys}
                )
            ),
        )
    event: Any = SimpleNamespace(defer=mock.Mock())

    charm._on_charm_config_changed(event)
    event.defer.assert_called_once_with()
    set_address = charm.lxd_set_address
    assert isinstance(set_address, mock.Mock)
    set_address.assert_not_called()
    assert not stored.config

    stored.lxd_initialized = True
    event.defer.reset_mock()
    with mock.patch("charm.os.path.exists", return_value=False):
        charm._on_charm_config_changed(event)

    for method in (
        "snap_install_lxd",
        "kernel_sysctl",
        "kernel_hardening",
        "snap_config_set",
        "_update_metrics_endpoint_app_data",
    ):
        getattr(charm, method).assert_called_once_with()
    assert charm.config_changed() == {}
    assert set_address.call_args_list == [
        mock.call("https", "192.0.2.1"),
        mock.call("metrics", "192.0.2.1"),
    ]
    event.defer.assert_not_called()


@pytest.mark.parametrize(
    ("app_version", "unit_version", "expected_name"),
    [("2.0", "2.0", None), ("1.0", "1.0", "client"), ("2.0", "1.0", "client.0")],
)
def test_https_relation_only_trusts_compatible_bags(app_version, unit_version, expected_name):
    """Reject unsupported bags and prefer the app bag when it is compatible."""
    app, unit = _Bag("client"), _Bag("client/0")
    relation = SimpleNamespace(
        app=app,
        units={unit},
        data={
            app: {"version": app_version, "certificate": "app-cert"},
            unit: {"version": unit_version, "certificate": "unit-cert"},
        },
    )
    local_unit, local_app = _Bag("lxd/0"), _Bag("lxd")
    relation.data[local_unit] = {}
    relation.data[local_app] = {}
    trust_add = mock.Mock(return_value=True)
    charm = _FakeCharm(
        config={"mode": "standalone"},
        _stored=SimpleNamespace(
            config={"lxd-listen-https": True},
            addresses={"https": "192.0.2.1"},
            lxd_clustered=False,
        ),
        unit=local_unit,
        app=local_app,
        lxd_trust_fingerprint=mock.Mock(return_value=""),
        lxd_trust_add=trust_add,
    )
    client = mock.Mock()
    client.host_info = {
        "environment": {
            "server_version": "5.21",
            "server_clustered": False,
            "addresses": ["192.0.2.1:8443"],
            "certificate": "server-cert",
            "certificate_fingerprint": "fingerprint",
        }
    }

    event: Any = SimpleNamespace(app=app, unit=unit, relation=relation)
    with mock.patch("charm.pylxd.Client", return_value=client) as client_factory:
        charm._on_https_relation_changed(event)

    if expected_name is None:
        client_factory.assert_not_called()
        trust_add.assert_not_called()
    else:
        cert = "app-cert" if expected_name == "client" else "unit-cert"
        trust_add.assert_called_once_with(
            cert=cert, name=f"juju-relation-{expected_name}", projects=""
        )


@pytest.mark.parametrize("clustered", [False, True])
def test_https_listener_toggle_refreshes_existing_relation(clustered):
    """Trust waiting clients on enable, withdraw on disable, and recover on the same relation."""
    app, remote_app = _Bag("lxd"), _Bag("client")
    unit = mock.Mock()
    unit.is_leader.return_value = True
    remote_units = {_Bag("client/0"), _Bag("client/1")}
    relation = SimpleNamespace(app=remote_app, units=remote_units, data=defaultdict(dict))
    for remote in remote_units:
        relation.data[remote] = {"version": "1.0", "certificate": remote.name}
    local_data = relation.data[app if clustered else unit]

    config = {"mode": "cluster" if clustered else "standalone", "lxd-listen-https": False}
    stored = SimpleNamespace(
        config=dict(config),
        addresses={},
        lxd_clustered=clustered,
        lxd_initialized=True,
        reboot_required="false",
    )
    trust_add = mock.Mock(return_value=True)
    trusted = set()
    charm = _FakeCharm(
        config=config,
        _stored=stored,
        app=app,
        unit=unit,
        model=SimpleNamespace(relations={"https": [relation]}),
        juju_space_get_address=mock.Mock(return_value="192.0.2.1"),
        lxd_trust_fingerprint=lambda *names: any(name in trusted for name in names),
        lxd_trust_add=trust_add,
        juju_set_proxy=mock.Mock(),
        _update_metrics_target=mock.Mock(),
        _update_metrics_endpoint_app_data=mock.Mock(),
        lxd_update_prometheus_manual_scrape_job=mock.Mock(),
        config_is_valid=mock.Mock(return_value=True),
        system_clear_reboot_required=mock.Mock(),
    )
    event = mock.Mock(relation=relation)
    with mock.patch("charm.pylxd.Client") as factory, mock.patch("charm.subprocess.run"):
        client = factory.return_value
        client.host_info = {
            "environment": {
                "server_name": "node",
                "server_clustered": clustered,
                "server_version": "5.21",
                "addresses": ["192.0.2.1:8443"],
                "certificate": "server-cert",
                "certificate_fingerprint": "fingerprint",
            }
        }
        client.cluster.members.all.return_value = []

        charm._on_https_relation_changed(event)
        assert not local_data
        trust_add.assert_not_called()

        config["lxd-listen-https"] = True
        if clustered:
            stored.lxd_clustered = False
            charm._on_charm_config_changed(event)
            event.defer.assert_called_once_with()
            assert stored.addresses["https"] == "192.0.2.1"
            assert not local_data
            stored.lxd_clustered = True

        charm._on_charm_config_changed(event)
        assert local_data["addresses"] == "192.0.2.1:8443"
        for remote in remote_units:
            name = "juju-relation-" + remote.name.replace("/", ".")
            trust_add.assert_any_call(cert=remote.name, name=name, projects="")
            trusted.add(name)
        assert trust_add.call_count == 2

        config["lxd-listen-https"] = False
        with mock.patch.object(charm, "lxd_set_address", return_value=False):
            charm._on_charm_config_changed(event)
        assert local_data["addresses"] == "192.0.2.1:8443"

        charm._on_charm_config_changed(event)
        assert "addresses" not in local_data
        assert local_data["certificate"] == "server-cert"

        config["lxd-listen-https"] = True
        charm._on_charm_config_changed(event)
        assert local_data["addresses"] == "192.0.2.1:8443"
        assert trust_add.call_count == 2


@pytest.mark.parametrize(
    "next_change", ["correct-certificate", "remove-untrusted", "remove-trusted"]
)
def test_https_relation_serves_trusted_clients_after_enrollment_failure(next_change, caplog):
    """A malformed certificate affects only its owner while other clients remain trusted."""
    local, enrolled, joining = _Bag("lxd/0"), _Bag("client/0"), _Bag("client/1")
    address = "192.0.2.1:8443"
    relation = SimpleNamespace(
        app=_Bag("client"),
        units={enrolled, joining},
        data=defaultdict(dict),
    )
    relation.data[local] = {"addresses": address, "certificate": "server-cert"}
    relation.data[enrolled] = {"version": "1.0", "certificate": "trusted-cert"}
    relation.data[joining] = {"version": "1.0", "certificate": "invalid-cert"}
    charm = _FakeCharm(
        config={"mode": "standalone"},
        _stored=SimpleNamespace(addresses={"https": address}, lxd_clustered=False),
        unit=local,
        lxd_trust_fingerprint=lambda name, *aliases: "fingerprint" if name.endswith(".0") else "",
        lxd_trust_remove=mock.Mock(),
    )
    event = mock.Mock(relation=relation, unit=joining, departing_unit=joining)
    with mock.patch("charm.pylxd.Client") as factory:
        factory.return_value.host_info = {
            "environment": {
                "server_version": "6.0",
                "server_clustered": False,
                "addresses": [address],
                "certificate": "server-cert",
                "certificate_fingerprint": "fingerprint",
            }
        }
        create = factory.return_value.certificates.create
        create.side_effect = lambda **kwargs: x509.load_pem_x509_certificate(kwargs["cert_data"])
        charm._on_https_relation_changed(event)
        assert create.call_count == 1
        assert "Failed to trust certificate for juju-relation-client.1" in caplog.text
        assert relation.data[local]["addresses"] == address
        assert relation.data[local]["certificate"] == "server-cert"

        if next_change == "correct-certificate":
            relation.data[joining]["certificate"] = _self_signed_pem()
            charm._on_https_relation_changed(event)
        else:
            leaving = enrolled if next_change == "remove-trusted" else joining
            relation.units.remove(leaving)
            charm._on_https_relation_departed(
                mock.Mock(relation=relation, unit=leaving, departing_unit=leaving)
            )

        if next_change == "remove-trusted":
            assert "addresses" not in relation.data[local]
        else:
            assert relation.data[local]["addresses"] == address


def test_https_refresh_failure_does_not_block_cluster_join():
    """Commit peer changes when publication fails and retry the refresh on the next hook."""
    calls = mock.Mock()
    calls.refresh.side_effect = ConnectionError("member unavailable")
    relations = [mock.Mock()]
    charm = _FakeCharm(
        config={"mode": "cluster"},
        unit=mock.Mock(is_leader=mock.Mock(return_value=True)),
        model=SimpleNamespace(relations={"https": relations}),
        _update_metrics_target=mock.Mock(),
        _update_metrics_endpoint_app_data=mock.Mock(),
        _leader_issue_join_token=calls.join,
        _refresh_https_relations=calls.refresh,
    )
    event = mock.Mock()
    charm._on_cluster_relation_changed(event)
    assert calls.mock_calls == [mock.call.join(event), mock.call.refresh(relations, event)]
    event.defer.assert_called_once_with()


@pytest.mark.parametrize("leader_address", ["192.0.2.1", ""])
def test_cluster_https_relation_publishes_client_api_endpoints(leader_address):
    """Clients receive the active HTTPS bindings even when the cluster uses a separate network."""
    app, remote = _Bag("lxd"), _Bag("client")
    unit = mock.Mock()
    charm = _FakeCharm(
        config={"mode": "cluster", "lxd-listen-https": True},
        _stored=SimpleNamespace(
            config={"lxd-listen-https": True},
            addresses={"https": leader_address},
            lxd_clustered=True,
        ),
        app=app,
        unit=unit,
        lxd_trust_fingerprint=mock.Mock(return_value="trusted"),
        _update_metrics_target=mock.Mock(),
        _update_metrics_endpoint_app_data=mock.Mock(),
        _leader_issue_join_token=mock.Mock(),
    )
    relation = SimpleNamespace(
        app=remote, units=set(), data={app: {}, remote: {"version": "1.0", "certificate": "cert"}}
    )
    event: Any = SimpleNamespace(app=remote, unit=None, relation=relation)
    with mock.patch("charm.pylxd.Client") as factory:
        client = factory.return_value
        client.host_info = {
            "environment": {
                "server_clustered": True,
                "server_name": "node1",
                "server_version": "5.21",
                "certificate": "server-cert",
                "certificate_fingerprint": "fingerprint",
                "addresses": ["192.0.2.1:9444"],
            }
        }
        client.cluster.members.all.return_value = [
            SimpleNamespace(server_name="node1", url="https://10.0.0.1:9443"),
            SimpleNamespace(server_name="node2", url="https://10.0.0.2:9443"),
        ]
        client.api.get.return_value.json.return_value = {
            "metadata": {"environment": {"addresses": []}}
        }
        member_env = client.api.get.return_value.json.return_value["metadata"]["environment"]
        charm._on_https_relation_changed(event)
        local_endpoints = ["192.0.2.1:9444"] if leader_address else []
        assert relation.data[app].get("addresses", "") == ",".join(local_endpoints)

        # The leader receives a peer change after the other unit opens its listener.
        member_env["addresses"] = ["[2001:db8::2]:9444"]
        charm.model = SimpleNamespace(relations={"https": [relation]})
        charm._on_cluster_relation_changed(mock.Mock())

    client.api.get.assert_called_with(params={"target": "node2"})
    assert relation.data[app]["addresses"] == ",".join([*local_endpoints, "[2001:db8::2]:9444"])


@pytest.mark.parametrize(
    ("endpoints", "current_url", "expected_url", "writes"),
    [
        (
            [{"url": "http://loki:3100/loki/api/v1/push"}],
            "http://loki:3100",
            "http://loki:3100",
            False,
        ),
        (
            [{"url": "http://other:3100/loki/api/v1/push"}],
            "http://loki:3100",
            "http://other:3100",
            True,
        ),
        ([], "http://loki:3100", None, True),
    ],
)
def test_loki_departure_updates_remaining_endpoint(endpoints, current_url, expected_url, writes):
    """Keep or switch endpoints, and clear the URL only when none remain."""
    charm = _FakeCharm(_loki_consumer=SimpleNamespace(loki_endpoints=endpoints))
    client = mock.Mock()
    client.has_api_extension.return_value = True
    config = {"loki.api.url": current_url, "other": "value"}
    client.api.get.return_value.json.return_value = {"metadata": {"config": config}}

    event: Any = SimpleNamespace()
    with mock.patch("charm.pylxd.Client", return_value=client):
        charm._on_loki_push_api_endpoint_departed(event)

    assert config.get("loki.api.url") == expected_url
    assert config["other"] == "value"
    assert client.api.put.call_count == int(writes)


@pytest.mark.parametrize(
    ("preseed", "address", "port", "endpoint"),
    [
        ("", "192.0.2.20", 8443, "192.0.2.20:8443"),
        ("", "2001:db8::20", 9443, "[2001:db8::20]:9443"),
        ("config: {}", "192.0.2.20", 9443, "192.0.2.20:9443"),
    ],
)
def test_cluster_init_address(preseed, address, port, endpoint):
    """Both initialization paths configure the cluster binding and remember the port."""
    space_address = mock.Mock(return_value=address)
    apply_preseed = mock.Mock()
    charm = _FakeCharm(
        config={
            "mode": "cluster",
            "lxd-preseed": preseed,
            "lxd-init-storage": False,
            "lxd-init-network": False,
            "lxd-cluster-port": port,
            "lxd-https-port": 9444,
            "lxd-metrics-port": 9101,
        },
        _stored=SimpleNamespace(config={}),
        unit=mock.Mock(),
        juju_space_get_address=space_address,
        lxd_apply_preseed=apply_preseed,
        juju_set_proxy=mock.Mock(),
    )
    with mock.patch("charm.pylxd.Client") as client:
        client.return_value.api.get.return_value.json.return_value = {"metadata": {"config": {}}}
        charm.lxd_init()

    space_address.assert_called_once_with("cluster")
    if preseed:
        config = yaml.safe_load(apply_preseed.call_args.args[0])["config"]
    else:
        config = client.return_value.api.put.call_args.kwargs["json"]["config"]
    assert config == {"cluster.https_address": endpoint}
    assert charm._stored.config["lxd-cluster-port"] == port
    assert charm._stored.config["lxd-https-port"] == 9444
    assert charm._stored.config["lxd-metrics-port"] == 9101


def test_cluster_join_uses_initialized_port():
    """A joining unit advertises the port it initialized, even with a pending config change."""
    apply_preseed = mock.Mock()
    charm = _FakeCharm(
        config={"lxd-cluster-port": 8443},
        _stored=SimpleNamespace(config={"lxd-cluster-port": 9443}),
        unit=mock.Mock(),
        model=SimpleNamespace(storages={}),
        juju_space_get_address=mock.Mock(return_value="2001:db8::21"),
        lxd_apply_preseed=apply_preseed,
    )
    charm.lxd_cluster_join("token", [])

    preseed = yaml.safe_load(apply_preseed.call_args.args[0])
    assert preseed["cluster"]["server_address"] == "[2001:db8::21]:9443"


@pytest.mark.parametrize("key", ["lxd-cluster-port", "lxd-https-port", "lxd-metrics-port"])
@pytest.mark.parametrize("port", [0, 65536])
def test_invalid_port_defers_install(key, port):
    """Installation can retry after the operator corrects an out-of-range port."""
    charm = _FakeCharm(
        config={
            "lxd-cluster-port": 8443,
            "lxd-https-port": 8443,
            "lxd-metrics-port": 9100,
            key: port,
        },
        _stored=SimpleNamespace(config={}, lxd_initialized=False),
        model=SimpleNamespace(storages={}),
        unit=mock.Mock(),
    )
    event = mock.Mock()
    charm._on_charm_install(event)

    assert charm.unit.status == BlockedStatus(f"{key} must be between 1 and 65535")
    event.defer.assert_called_once_with()


@pytest.mark.parametrize(
    ("mode", "key"), [("standalone", "lxd-https-port"), ("cluster", "lxd-cluster-port")]
)
def test_metrics_port_collision_defers_install(mode, key):
    """Reject colliding ports before initialization, even with metrics initially disabled."""
    config = {
        "mode": mode,
        "lxd-https-port": 8443,
        "lxd-cluster-port": 9443,
        "lxd-metrics-port": 9100,
    }
    config["lxd-metrics-port"] = config[key]
    charm = _FakeCharm(
        config=config,
        _stored=SimpleNamespace(config={}, lxd_initialized=False),
        model=SimpleNamespace(storages={}),
        unit=mock.Mock(),
    )
    event = mock.Mock()
    charm._on_charm_install(event)
    event.defer.assert_called_once_with()
    assert charm.unit.status == BlockedStatus(f"lxd-metrics-port must differ from {key}")
    config["lxd-metrics-port"] = 9100
    assert charm.config_is_valid()


@pytest.mark.parametrize("key", ["lxd-cluster-port", "lxd-https-port", "lxd-metrics-port"])
def test_port_upgrade(key):
    """Older units adopt the default, and later upgrades preserve the initialized port."""
    charm = _FakeCharm(
        config={"lxd-cluster-port": 8443, "lxd-https-port": 8443, "lxd-metrics-port": 9100},
        _stored=SimpleNamespace(config={}, lxd_initialized=True),
        model=SimpleNamespace(storages={}),
        unit=mock.Mock(),
        resource_sideload=mock.Mock(),
    )
    charm._on_charm_upgrade(mock.Mock())
    assert charm.config_is_valid()

    initialized_port = charm.config[key]
    charm.config[key] = 9443
    charm._on_charm_upgrade(mock.Mock())
    assert charm._stored.config[key] == initialized_port
    assert not charm.config_is_valid()


@pytest.mark.parametrize("outcome", ["deleted", "missing", "disabled", "api-error"])
def test_cluster_departure_preserves_members_until_removed(outcome):
    """Keep peer data and defer on failure; clear it when deletion is complete."""
    app = _Bag("lxd")
    peers = SimpleNamespace(data=defaultdict(dict))
    peers.data[app].update({"version": "1.0", "members": '{"lxd/1":"node-1"}'})
    unit = SimpleNamespace(is_leader=mock.Mock(return_value=True), status=ActiveStatus())
    unit_blocked = mock.Mock()
    charm = _FakeCharm(
        _stored=SimpleNamespace(lxd_clustered=True),
        app=app,
        unit=unit,
        peers=peers,
        unit_blocked=unit_blocked,
    )
    event: Any = SimpleNamespace(unit=_Bag("lxd/1"), defer=mock.Mock())
    client = mock.Mock()
    client.cluster.enabled = outcome != "disabled"
    response = mock.Mock(status_code=500)
    response.json.return_value = {"error": "API failure"}
    if outcome == "missing":
        client.cluster.members.get.side_effect = pylxd.exceptions.NotFound(response)
    elif outcome == "api-error":
        client.cluster.members.get.return_value.delete.side_effect = (
            pylxd.exceptions.LXDAPIException(response)
        )

    with mock.patch("charm.pylxd.Client", return_value=client):
        charm._on_cluster_relation_departed(event)

    if outcome == "api-error":
        assert charm.get_peer_data_dict(app, "members") == {"lxd/1": "node-1"}
        unit_blocked.assert_called_once()
        event.defer.assert_called_once_with()
    else:
        assert charm.get_peer_data_dict(app, "members") == {}
        event.defer.assert_not_called()
        unit_blocked.assert_not_called()


@pytest.mark.parametrize(
    "replacement_status",
    [
        None,
        BlockedStatus("An unrelated problem"),
        BlockedStatus("Failed to remove node-2 from the cluster: API failure"),
        MaintenanceStatus("Performing maintenance"),
    ],
)
def test_cluster_departure_retry_clears_only_its_own_block(replacement_status):
    """A successful retry clears its removal failure but preserves unrelated statuses."""
    app = _Bag("lxd")
    peers = SimpleNamespace(data=defaultdict(dict))
    peers.data[app].update({"version": "1.0", "members": '{"lxd/1":"node-1"}'})
    unit = SimpleNamespace(is_leader=mock.Mock(return_value=True), status=ActiveStatus())
    charm = _FakeCharm(
        _stored=SimpleNamespace(lxd_clustered=True), app=app, unit=unit, peers=peers
    )
    event: Any = SimpleNamespace(unit=_Bag("lxd/1"), defer=mock.Mock())
    client = mock.Mock()
    client.cluster.enabled = True
    response = mock.Mock(status_code=500)
    response.json.return_value = {"error": "API failure"}
    client.cluster.members.get.return_value.delete.side_effect = [
        pylxd.exceptions.LXDAPIException(response),
        None,
    ]

    with mock.patch("charm.pylxd.Client", return_value=client):
        charm._on_cluster_relation_departed(event)
        assert isinstance(unit.status, BlockedStatus)
        assert charm.get_peer_data_dict(app, "members") == {"lxd/1": "node-1"}
        if replacement_status is not None:
            unit.status = replacement_status
        charm._on_cluster_relation_departed(event)

    event.defer.assert_called_once_with()
    assert charm.get_peer_data_dict(app, "members") == {}
    if replacement_status is None:
        assert isinstance(unit.status, ActiveStatus)
    else:
        assert unit.status == replacement_status


@pytest.mark.parametrize(
    ("resource", "suffix", "path_attr", "method"),
    [
        ("lxd-snap", ".snap", "lxd_snap_path", "snap_sideload_lxd"),
        ("lxd-binary", "", "lxd_binary_path", "snap_sideload_lxd_binary"),
    ],
)
def test_sideload_tarball_without_arch_clears_previous_path(
    tmp_path, resource, suffix, path_attr, method
):
    """A subsequent incompatible tarball must not reuse a deleted extracted file."""
    matching = tmp_path / "matching.tar"
    missing = tmp_path / "missing.tar"
    for path, name in (
        (matching, f"lxd_{os.uname().machine}{suffix}"),
        (missing, f"lxd_unsupported-arch{suffix}"),
    ):
        with tarfile.open(path, "w") as archive:
            info = tarfile.TarInfo(name)
            info.size = 4
            archive.addfile(info, io.BytesIO(b"data"))

    resources = {resource: str(matching)}
    stored = SimpleNamespace(lxd_snap_path="", lxd_binary_path="")
    charm = _FakeCharm(
        _stored=stored,
        model=SimpleNamespace(
            resources=SimpleNamespace(fetch=lambda name: resources.get(name, ""))
        ),
        snap_sideload_lxd=mock.Mock(),
        snap_sideload_lxd_binary=mock.Mock(),
    )
    sideload = getattr(charm, method)
    sideload.side_effect = lambda: (
        os.path.isfile(getattr(stored, path_attr)) or pytest.fail("sideload path does not exist")
    )
    mkdtemp = tempfile.mkdtemp

    with mock.patch("charm.tempfile.mkdtemp", side_effect=lambda: mkdtemp(dir=tmp_path)):
        charm.resource_sideload()
        assert not os.path.exists(getattr(stored, path_attr))
        resources[resource] = str(missing)
        charm.resource_sideload()

    sideload.assert_called_once_with()
    assert getattr(stored, path_attr) == ""
    assert sorted(p.name for p in tmp_path.iterdir()) == ["matching.tar", "missing.tar"]


@pytest.mark.parametrize("listener", ["https", "metrics"])
@pytest.mark.parametrize(
    ("addr", "endpoint", "command"),
    [
        ("192.0.2.10", "192.0.2.10:9444", "open-port"),
        ("2001:db8::10", "[2001:db8::10]:9444", "open-port"),
        ("", "", "close-port"),
    ],
)
def test_listener_uses_initialized_port(listener, addr, endpoint, command):
    """The LXD endpoint and Juju firewall use the same port despite a pending change."""
    charm = _FakeCharm(
        config={f"lxd-{listener}-port": 8443},
        _stored=SimpleNamespace(config={f"lxd-{listener}-port": 9444}, addresses={}),
    )
    with mock.patch("charm.pylxd.Client") as client, mock.patch("charm.subprocess.run") as run:
        assert charm.lxd_set_address(listener, addr)

    client.return_value.api.patch.assert_called_once_with(
        json={"config": {f"core.{listener}_address": endpoint}}
    )
    assert run.call_args.args[0] == [command, "9444", "--endpoints", listener]
    assert charm._stored.addresses[listener] == addr


def test_metrics_port_is_https_unless_metrics_listener_enabled():
    """The metrics port is the HTTPS port unless the dedicated metrics listener is on."""
    assert _charm_with_spaces({}).metrics_port == 8443
    assert _charm_with_spaces({}, listen_metrics=True).metrics_port == 9100


def test_metrics_address_prefers_metrics_space():
    """The metrics space is used when it has an address."""
    charm = _charm_with_spaces({"metrics": "10.0.0.1", "https": "10.0.0.2"}, listen_metrics=True)

    assert charm.metrics_address == "10.0.0.1"


def test_metrics_address_uses_https_space_for_shared_listener():
    """Scraping the shared listener uses both its binding and its configured port."""
    charm = _charm_with_spaces(
        {"metrics": "10.0.0.1", "https": "10.0.0.2"}, https_port=9444, metrics_port=9101
    )

    assert charm.metrics_target == "10.0.0.2:9444"


def test_metrics_address_brackets_ipv6():
    """IPv6 addresses are wrapped in brackets so a port can be appended."""
    charm = _charm_with_spaces({"https": "2001:db8::1"})

    assert charm.metrics_address == "[2001:db8::1]"


def test_metrics_address_empty_without_addresses():
    """No address in either space yields an empty metrics address."""
    assert _charm_with_spaces({}).metrics_address == ""


def test_metrics_target_combines_address_and_metrics_port():
    """The metrics target is the address and the metrics port."""
    charm = _charm_with_spaces({"metrics": "10.0.0.1"}, listen_metrics=True, metrics_port=9101)

    assert charm.metrics_target == "10.0.0.1:9101"


def test_pending_metrics_toggle_keeps_applied_target():
    """A requested listener change only reaches Prometheus after it succeeds."""
    charm = _charm_with_spaces(
        {"https": "10.0.0.1", "metrics": "10.0.0.2"}, https_port=9444, metrics_port=9101
    )
    charm.config["lxd-listen-metrics"] = True
    assert charm.metrics_target == "10.0.0.1:9444"


def test_metrics_target_empty_without_address():
    """No metrics address yields an empty metrics target."""
    assert _charm_with_spaces({}).metrics_target == ""


def test_juju_space_get_address_without_binding_is_empty():
    """No binding for the space yields an empty address."""
    charm = _FakeCharm(model=SimpleNamespace(get_binding=lambda name: None))

    assert charm.juju_space_get_address("cluster") == ""


@pytest.mark.parametrize("addresses", [[], ["host.example"]])
def test_juju_space_get_address_without_ip_is_empty(addresses):
    """Hostnames and empty ingress lists yield an empty address."""
    assert _charm_with_addresses(addresses).juju_space_get_address("cluster") == ""


def test_juju_space_get_address_skips_hostnames():
    """The first ingress address that parses as an IP is returned."""
    charm = _charm_with_addresses(["host.example", "10.0.0.5", "2001:db8::1"])

    assert charm.juju_space_get_address("cluster") == "10.0.0.5"


def test_juju_space_get_address_require_ipv4():
    """With require_ipv4, an IPv6-only space yields an empty address."""
    charm = _charm_with_addresses(["2001:db8::1", "10.0.0.5"])
    assert charm.juju_space_get_address("cluster", require_ipv4=True) == "10.0.0.5"

    charm = _charm_with_addresses(["2001:db8::1"])
    assert charm.juju_space_get_address("cluster", require_ipv4=True) == ""


def test_get_tls_san_dnsnames_returns_dns_names():
    """DNS names from the SAN extension are returned in order."""
    pem = _self_signed_pem(["lxd.example", "lxd-2.example"])

    assert LxdCharm._get_tls_san_dnsnames(pem) == ["lxd.example", "lxd-2.example"]


def test_get_tls_san_dnsnames_without_san_is_empty():
    """A certificate without a SAN extension yields no DNS names."""
    assert LxdCharm._get_tls_san_dnsnames(_self_signed_pem()) == []


def test_get_tls_san_dnsnames_invalid_pem_is_empty():
    """Data that is not a PEM certificate yields no DNS names."""
    assert LxdCharm._get_tls_san_dnsnames("not a certificate") == []


@pytest.mark.parametrize(("mode", "path"), [("standalone", SERVER_CRT), ("cluster", CLUSTER_CRT)])
def test_get_tls_ca_cert_reads_mode_specific_file(mode, path):
    """The CA certificate is cluster.crt in cluster mode and server.crt otherwise."""
    charm = _FakeCharm(config={"mode": mode})

    with mock.patch("charm.os.path.exists", return_value=True) as exists:
        with mock.patch("builtins.open", mock.mock_open(read_data="PEM")) as opened:
            assert charm._get_tls_ca_cert() == "PEM"

    exists.assert_called_once_with(path)
    opened.assert_called_once_with(path)


def test_get_tls_ca_cert_missing_file_is_empty():
    """A missing certificate file yields an empty string."""
    charm = _FakeCharm(config={"mode": "cluster"})

    with mock.patch("charm.os.path.exists", return_value=False):
        assert charm._get_tls_ca_cert() == ""


def test_get_tls_ca_cert_read_error_is_empty():
    """A certificate file that cannot be read yields an empty string."""
    charm = _FakeCharm(config={"mode": "standalone"})

    with mock.patch("charm.os.path.exists", return_value=True):
        with mock.patch("builtins.open", side_effect=PermissionError(13, "Permission denied")):
            assert charm._get_tls_ca_cert() == ""


def test_add_trusted_client_requires_cert_or_url():
    """The action fails when neither cert nor cert-url is given."""
    trust_add = mock.Mock(return_value=True)
    charm = _FakeCharm(lxd_trust_add=trust_add)
    event = _event()

    charm._on_action_add_trusted_client(event)

    event.fail.assert_called_once()
    trust_add.assert_not_called()


def test_add_trusted_client_normalizes_single_line_cert():
    """A certificate on one line is split back into PEM lines before it is trusted."""
    trust_add = mock.Mock(return_value=True)
    charm = _FakeCharm(lxd_trust_add=trust_add)
    pem = "-----BEGIN CERTIFICATE----- MIIB abc -----END CERTIFICATE-----"
    event = _event(name="client", cert=pem)

    charm._on_action_add_trusted_client(event)

    trust_add.assert_called_once_with(
        cert="-----BEGIN CERTIFICATE-----\nMIIB\nabc\n-----END CERTIFICATE-----",
        name="client",
        projects="",
    )
    event.set_results.assert_called_once_with({"result": "The client certificate is now trusted"})


def test_add_trusted_client_success_message_lists_projects():
    """The success message names the projects the certificate was trusted for."""
    charm = _FakeCharm(lxd_trust_add=mock.Mock(return_value=True))
    event = _event(name="client", cert="PEM", projects="default,dev")

    charm._on_action_add_trusted_client(event)

    msg = "The client certificate is now trusted for the following project(s): default,dev"
    event.set_results.assert_called_once_with({"result": msg})


def test_add_trusted_client_reports_trust_failure():
    """The action fails when the certificate cannot be added to the trust store."""
    charm = _FakeCharm(lxd_trust_add=mock.Mock(return_value=False))
    event = _event(name="client", cert="PEM")

    charm._on_action_add_trusted_client(event)

    event.fail.assert_called_once_with("Failed to add the certificate to the trusted list")


def test_add_trusted_client_fetches_cert_from_url():
    """The certificate is downloaded from cert-url when no cert is given."""
    trust_add = mock.Mock(return_value=True)
    charm = _FakeCharm(lxd_trust_add=trust_add)
    response = mock.Mock()
    response.read.return_value = b"PEMDATA"
    event = _event(**{"cert-url": "https://example.com/cert.pem"})

    with mock.patch("charm.urlopen", return_value=response) as urlopen:
        charm._on_action_add_trusted_client(event)

    urlopen.assert_called_once_with("https://example.com/cert.pem")
    trust_add.assert_called_once_with(cert="PEMDATA", name="unknown", projects="")


def test_add_trusted_client_prefers_cert_over_cert_url():
    """When both are given, cert is used and cert-url is not fetched."""
    trust_add = mock.Mock(return_value=True)
    charm = _FakeCharm(lxd_trust_add=trust_add)
    event = _event(**{"cert": "PEM", "cert-url": "https://example.com/cert.pem"})

    with mock.patch("charm.urlopen") as urlopen:
        charm._on_action_add_trusted_client(event)

    urlopen.assert_not_called()
    trust_add.assert_called_once_with(cert="PEM", name="unknown", projects="")


def test_add_trusted_client_rejects_non_http_url():
    """A cert-url that is not http or https is rejected without fetching it."""
    trust_add = mock.Mock(return_value=True)
    charm = _FakeCharm(lxd_trust_add=trust_add)
    event = _event(**{"cert-url": "ftp://example.com/cert.pem"})

    with mock.patch("charm.urlopen") as urlopen:
        charm._on_action_add_trusted_client(event)

    event.fail.assert_called_once_with(
        'The cert-url parameter needs to start with "http://" or "https://".'
    )
    urlopen.assert_not_called()
    trust_add.assert_not_called()


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (
            HTTPError("https://example.com/cert.pem", 404, "Not Found", Message(), io.BytesIO()),
            "The server couldn't fulfill the request. Error code: 404",
        ),
        (
            URLError("name resolution failed"),
            "We failed to reach a server. Reason: name resolution failed",
        ),
    ],
)
def test_add_trusted_client_reports_fetch_errors(error, message):
    """Download errors are reported to the operator and nothing is trusted."""
    trust_add = mock.Mock(return_value=True)
    charm = _FakeCharm(lxd_trust_add=trust_add)
    event = _event(**{"cert-url": "https://example.com/cert.pem"})

    with mock.patch("charm.urlopen", side_effect=error):
        charm._on_action_add_trusted_client(event)

    event.fail.assert_called_once_with(message)
    trust_add.assert_not_called()


def test_get_client_token_requires_https_listener():
    """The action fails when the HTTPS listener is disabled."""
    charm = _FakeCharm(_stored=SimpleNamespace(config={"lxd-listen-https": False}))
    event = _event(name="client")

    charm._on_action_get_client_token(event)

    event.fail.assert_called_once()
    assert "lxd-listen-https=false" in event.fail.call_args.args[0]


def test_get_client_token_requires_name():
    """The action fails when the name parameter is missing."""
    charm = _FakeCharm(_stored=SimpleNamespace(config={"lxd-listen-https": True}))
    event = _event()

    charm._on_action_get_client_token(event)

    event.fail.assert_called_once_with("Missing required parameter: name")


def test_get_client_token_returns_token():
    """The token is returned with the client name in the result."""
    token_fn = mock.Mock(return_value="TOKEN")
    charm = _FakeCharm(
        _stored=SimpleNamespace(config={"lxd-listen-https": True}),
        lxd_trust_token=token_fn,
    )
    event = _event(name="client", projects="default")

    charm._on_action_get_client_token(event)

    token_fn.assert_called_once_with(name="client", projects="default")
    event.set_results.assert_called_once_with(
        {"result": "Client client certificate add token:\nTOKEN"}
    )


@pytest.mark.parametrize(
    ("certs", "expected"),
    [
        (None, ""),
        ([], ""),
        (
            [{"name": "other", "fingerprint": "one"}, {"name": "metrics", "fingerprint": "two"}],
            "two",
        ),
    ],
)
def test_trust_fingerprint_reads_certificate_records(certs, expected):
    """Look up a certificate by name, including on a newly deployed unit."""
    with mock.patch("charm.pylxd.Client") as factory:
        get = factory.return_value.api.certificates.get
        get.return_value.json.return_value = {"metadata": certs}
        assert _FakeCharm().lxd_trust_fingerprint("metrics") == expected
    get.assert_called_once_with(params={"recursion": 1})


def test_remove_trusted_client_requires_fingerprint():
    """The action fails when the fingerprint parameter is missing."""
    remove = mock.Mock(return_value=True)
    charm = _FakeCharm(lxd_trust_remove=remove)
    event = _event()

    charm._on_action_remove_trusted_client(event)

    event.fail.assert_called_once_with("Missing required parameter: fingerprint")
    remove.assert_not_called()


def test_remove_trusted_client_normalizes_openssl_fingerprint():
    """An openssl-formatted fingerprint is reduced to 64 hex characters before removal."""
    remove = mock.Mock(return_value=True)
    charm = _FakeCharm(lxd_trust_remove=remove)
    fingerprint = "AB" * 32
    event = _event(fingerprint="sha256 Fingerprint=" + ":".join(["AB"] * 32))

    charm._on_action_remove_trusted_client(event)

    remove.assert_called_once_with(fingerprint)
    event.set_results.assert_called_once_with(
        {"result": "The client certificate is no longer trusted"}
    )


def test_remove_trusted_client_rejects_invalid_fingerprint():
    """A fingerprint that is not 64 hex characters is rejected."""
    remove = mock.Mock(return_value=True)
    charm = _FakeCharm(lxd_trust_remove=remove)
    event = _event(fingerprint="ABCD")

    charm._on_action_remove_trusted_client(event)

    event.fail.assert_called_once_with("Invalid fingerprint")
    remove.assert_not_called()


def test_remove_trusted_client_reports_removal_failure():
    """The action fails when the certificate cannot be removed."""
    charm = _FakeCharm(lxd_trust_remove=mock.Mock(return_value=False))
    event = _event(fingerprint="AB" * 32)

    charm._on_action_remove_trusted_client(event)

    event.fail.assert_called_once_with(
        "The client certificate was not removed, see the logs for details"
    )


def test_show_pending_config_reports_config_changed():
    """The pending action returns the changed config keys."""
    charm = _FakeCharm(config_changed=mock.Mock(return_value={"sysctl-tuning": True}))
    event = _event()

    charm._on_action_show_pending_config(event)

    event.set_results.assert_called_once_with({"pending": {"sysctl-tuning": True}})


@pytest.mark.parametrize("stored_name", ["juju-relation-client.0", "juju-relation-client/0"])
def test_https_relation_departed_removes_current_or_legacy_unit_certificate(stored_name):
    """Units enrolled with either spelling can depart cleanly."""
    remove = mock.Mock()
    charm = _FakeCharm(config={"mode": "standalone"}, lxd_trust_remove=remove)
    with mock.patch("charm.pylxd.Client") as factory:
        factory.return_value.api.certificates.get.return_value.json.return_value = {
            "metadata": [{"name": stored_name, "fingerprint": "ABC"}]
        }
        charm._on_https_relation_departed(
            mock.Mock(unit=_Bag("client/0"), relation=mock.Mock(units=set()))
        )

    remove.assert_called_once_with("ABC")


def test_https_relation_broken_removes_departed_app_certificate():
    """The client certificate named after the departed app is removed from the trust store."""
    fingerprint_fn = mock.Mock(return_value="ABC")
    remove = mock.Mock(return_value=True)
    charm = _FakeCharm(
        config={"mode": "standalone"},
        lxd_trust_fingerprint=fingerprint_fn,
        lxd_trust_remove=remove,
    )

    charm._on_https_relation_broken(mock.Mock(app=_Bag("grafana")))

    fingerprint_fn.assert_called_once_with("juju-relation-grafana")
    remove.assert_called_once_with("ABC")


def test_https_relation_broken_ignores_non_leader_in_cluster_mode():
    """In cluster mode only the leader removes the certificate."""
    remove = mock.Mock(return_value=True)
    charm = _FakeCharm(
        config={"mode": "cluster"},
        unit=SimpleNamespace(is_leader=lambda: False),
        _stored=SimpleNamespace(lxd_clustered=True),
        lxd_trust_remove=remove,
    )

    charm._on_https_relation_broken(mock.Mock(app=_Bag("grafana")))

    remove.assert_not_called()


@pytest.mark.parametrize("name", ["", "lxd/0-metrics"])
def test_generate_cert_key_pair_rejects_invalid_name(name):
    """Empty names and names containing a slash are rejected before running openssl."""
    charm = _FakeCharm()

    with mock.patch("charm.subprocess.run") as run:
        assert charm.lxd_generate_cert_key_pair(name) == ("", "")

    run.assert_not_called()
