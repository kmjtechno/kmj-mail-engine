"""Offline regressions for stateless public prebind handoff V2; no host changes."""
import importlib.util
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


def load(name):
    p = Path(__file__).with_name(name + ".py")
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m = load("elite-mail-public-stateless-prebind-handoff")
listener = load("elite-mail-public-stateless-listener-recovery")
LEAF = "ba79b9022978bff73631bcd9586c768ec008811ddf9784a510560b230fc11e7d"


class Tests(unittest.TestCase):
    def test_stateless_dropin_invariants(self):
        raw = m.stateless_dropin().decode("ascii")
        self.assertIn("BindsTo=kmj-mail-public-proxy-fence.service", raw)
        self.assertIn("LoadCredential=kmj-public-fullchain.pem:/etc/kmj-mail-engine/public-proxy/kmj-public-fullchain.pem", raw)
        self.assertIn("LoadCredential=kmj-public-privkey.pem:/etc/kmj-mail-engine/public-proxy/kmj-public-privkey.pem", raw)
        for port in (3527, 3528, 3529, 3530, 3993, 3994, 38443):
            self.assertIn(f"SocketBindAllow=ipv4:tcp:{port}", raw)
        for pub in (25, 465, 587, 993):
            self.assertNotIn(f"SocketBindAllow=ipv4:tcp:{pub}", raw)

    def test_stateless_registry_readback_and_v2_witness(self):
        rows = {}
        for i, (name, spec) in enumerate({**listener.private_specs(), **listener.proxy_specs()}.items(), 1):
            rows[f"lid{i}"] = {"id": f"lid{i}", **spec}
        mock_listener = Mock()
        mock_listener.private_specs.return_value = listener.private_specs()
        mock_listener.proxy_specs.return_value = listener.proxy_specs()
        mock_listener.observe.return_value = rows

        mock_transport = Mock()
        mock_transport.observe.return_value = {"@type": "Text", "value": "PEM"}
        mock_tls = Mock()
        mock_tls.leaf.return_value = LEAF
        mock_milter = Mock()
        mock_milter.all_filters.return_value = [{"id": "milter1", "name": "kmj-native"}]
        mock_milter.exact_filter.return_value = "milter1"
        mock_milter.effective_stage.return_value = {"maxMessageSize": 26214400}
        mock_milter.target_size_matches.return_value = True

        rb = m.stateless_registry_readback(
            lambda obj, op, args: {"list": []},
            lambda: True,
            mock_listener,
            mock_transport,
            mock_tls,
            mock_milter,
            expected_milter_id="milter1",
            expected_cert_id="cert1",
            expected_public_leaf=LEAF,
        )
        self.assertEqual(rb["certificate_leaf_sha256"], LEAF)
        self.assertEqual(rb["certificate_id"], "cert1")

        witness = {
            "schema": m.SCHEMA_WITNESS_V2,
            "source_sha": m.SOURCE,
            "verified_at": 1797593000,
            "public_cutover": False,
            "registry_cas_supported": False,
            "recovery_stopped": True,
            "recovery_instance_sha256": "a" * 64,
            "readback": rb,
        }
        raw = m.canonical(witness)
        grant = {"issued_at": 1797593100, "hashes": {"registry_witness_sha256": m.sha(raw), "leaf_sha256": LEAF}}
        self.assertEqual(m.verify_v2_registry_witness(raw, grant)["schema"], m.SCHEMA_WITNESS_V2)

        bad_witness = dict(witness, registry_cas_supported=True)
        bad_raw = m.canonical(bad_witness)
        bad_grant = {"issued_at": 1797593100, "hashes": {"registry_witness_sha256": m.sha(bad_raw), "leaf_sha256": LEAF}}
        with self.assertRaisesRegex(m.Refused, "STATELESS_PREBIND_WITNESS_SCOPE"):
            m.verify_v2_registry_witness(bad_raw, bad_grant)

    def test_refuses_secret_export_and_non_elite_host(self):
        mock_listener = Mock()
        mock_listener.private_specs.return_value = listener.private_specs()
        mock_listener.proxy_specs.return_value = listener.proxy_specs()
        mock_listener.observe.side_effect = lambda read, g: read("Certificate", "get", {"properties": ["privateKey"]})
        with self.assertRaisesRegex(m.Refused, "STATELESS_PREBIND_NO_SECRET_EXPORT"):
            m.stateless_registry_readback(
                lambda o, op, a: {}, lambda: True, mock_listener, Mock(), Mock(), Mock(),
                expected_milter_id="m1", expected_cert_id="c1", expected_public_leaf=LEAF,
            )
        with patch.object(m.os, "getuid", return_value=1000), patch.object(m.socket, "gethostname", return_value="other"):
            with self.assertRaisesRegex(m.Refused, "STATELESS_PREBIND_ELITE_ROOT"):
                m.main()


if __name__ == "__main__":
    unittest.main()
