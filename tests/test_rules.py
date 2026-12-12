"""Tests for the banner-evidence rule table, ranking, and context handling."""

from exposure_triage.parse import ScriptObs, ServiceObs
from exposure_triage.rules import build_item, build_queue


def svc(**kw) -> ServiceObs:
    base = {
        "ip": "192.0.2.10",
        "port": 80,
        "protocol": "tcp",
        "state": "open",
        "addresses": ("192.0.2.10",),
        "source_format": "nmap-xml",
        "source_file": "test.xml",
    }
    base.update(kw)
    return ServiceObs(**base)


def test_docker_api_port_is_p1_with_manual_check_language():
    item = build_item(svc(port=2375, service_name="docker", product="Docker"), "auto")
    assert item.primary_rule == "CP-DOCKER-API"
    assert item.priority == "P1"
    assert item.category == "control-plane"
    assert "Manually confirm" in item.manual_check


def test_masscan_port_only_row_still_ranks_docker_port():
    item = build_item(svc(ip="203.0.113.20", port=2375, source_format="masscan-json"), "auto")
    assert item.primary_rule == "CP-DOCKER-API"
    assert "masscan-json" in item.evidence


def test_jenkins_product_on_8080_beats_generic_http():
    item = build_item(
        svc(port=8080, service_name="http", product="Jenkins", version="2.440"),
        "internal",
    )
    assert item.primary_rule == "CP-JENKINS"
    assert "CL-HTTP" in item.rule_ids  # secondary match kept, one queue item only
    assert item.priority in {"P1", "P2"}


def test_product_matching_is_anchored_notdocker_does_not_match():
    item = build_item(
        svc(port=9999, service_name="http", product="NotDocker word counter"), "internal"
    )
    assert "CP-DOCKER-API" not in item.rule_ids
    assert item.primary_rule == "CL-HTTP"


def test_named_service_on_nonstandard_port_still_matches():
    item = build_item(svc(port=16379, service_name="redis", product="Redis"), "internal")
    assert item.primary_rule == "DS-REDIS"


def test_ftp_cleartext_fires_without_tls_tunnel():
    item = build_item(svc(port=21, service_name="ftp", product="vsftpd"), "internal")
    assert item.primary_rule == "CL-FTP"
    assert item.priority == "P2"


def test_ftp_over_tls_does_not_fire_cleartext_rule():
    item = build_item(
        svc(port=21, service_name="ftp", product="vsftpd", tunnel="ssl"), "internal"
    )
    assert "CL-FTP" not in item.rule_ids
    assert item.primary_rule == "TLS-SERVICE"
    assert item.priority == "P4"


def test_telnet_is_one_item_with_both_rule_ids():
    item = build_item(svc(port=23, service_name="telnet"), "internal")
    assert item.primary_rule == "CL-TELNET"
    assert set(item.rule_ids) == {"RM-TELNET", "CL-TELNET"}


def test_ftp_anon_allowed_script_boosts_item():
    plain = build_item(svc(port=21, service_name="ftp", product="vsftpd"), "internal")
    anon = build_item(
        svc(
            port=21,
            service_name="ftp",
            product="vsftpd",
            scripts=(
                ScriptObs(id="ftp-anon", output="Anonymous FTP login allowed (FTP code 230)"),
            ),
        ),
        "internal",
    )
    assert "SCRIPT-FTP-ANON" in anon.rule_ids
    assert anon.score == plain.score + 15


def test_ftp_anon_not_allowed_script_does_not_boost():
    item = build_item(
        svc(
            port=21,
            service_name="ftp",
            product="vsftpd",
            scripts=(ScriptObs(id="ftp-anon", output="Anonymous FTP login not allowed"),),
        ),
        "internal",
    )
    assert "SCRIPT-FTP-ANON" not in item.rule_ids
    assert "not allowed" not in item.reason


def test_vuln_scripts_merge_into_one_rule_and_list_cves():
    item = build_item(
        svc(
            port=80,
            service_name="http",
            product="Apache httpd",
            scripts=(
                ScriptObs(id="http-vuln-cve2021-41773", output="CVE-2021-41773 path traversal"),
                ScriptObs(id="vuln", output="also mentions CVE-2021-41773 and CVE-2024-38477"),
                ScriptObs(id="http-title", output="Welcome"),
            ),
        ),
        "internal",
    )
    assert item.rule_ids.count("SCRIPT-VULN-LISTED") == 1
    assert "CVE-2021-41773" in item.reason
    assert "CVE-2024-38477" in item.reason
    assert "http-title" not in item.reason


def test_vuln_category_scripts_without_vuln_in_id_list_cves():
    cases = [
        ("vulners", "CVE-2021-41773 7.5 apache", "CVE-2021-41773"),
        ("ssl-heartbleed", "VULNERABLE: CVE-2014-0160\nState: VULNERABLE", "CVE-2014-0160"),
        ("ssl-poodle", "State: VULNERABLE\nCVE-2014-3566", "CVE-2014-3566"),
    ]
    for script_id, output, cve in cases:
        item = build_item(
            svc(
                port=443,
                service_name="https",
                product="Apache httpd",
                scripts=(ScriptObs(id=script_id, output=output),),
            ),
            "internal",
        )
        assert "SCRIPT-VULN-LISTED" in item.rule_ids, script_id
        assert cve in item.reason, script_id


def test_non_vuln_scripts_stay_ignored_even_with_cve_text():
    item = build_item(
        svc(
            port=443,
            service_name="https",
            scripts=(
                ScriptObs(id="http-title", output="Welcome CVE-2021-41773"),
                ScriptObs(id="ssl-cert", output="Subject: CN=x CVE-2021-41773"),
            ),
        ),
        "internal",
    )
    assert "SCRIPT-VULN-LISTED" not in item.rule_ids
    assert "CVE-2021-41773" not in item.reason


def test_vuln_category_script_reporting_not_vulnerable_is_ignored():
    item = build_item(
        svc(
            port=443,
            service_name="https",
            scripts=(ScriptObs(id="ssl-heartbleed", output="State: NOT VULNERABLE"),),
        ),
        "internal",
    )
    assert "SCRIPT-VULN-LISTED" not in item.rule_ids


def test_no_item_text_claims_exploitability():
    samples = [
        svc(port=2375, service_name="docker", product="Docker"),
        svc(port=27017, service_name="mongodb"),
        svc(
            port=21,
            service_name="ftp",
            scripts=(ScriptObs(id="ftp-anon", output="Anonymous FTP login allowed"),),
        ),
        svc(port=23, service_name="telnet"),
        svc(port=6379, service_name="redis"),
    ]
    banned = ("vulnerable", "unauthenticated", "exploitable", "compromised", "backdoor")
    for sample in samples:
        item = build_item(sample, "external")
        text = f"{item.reason} {item.manual_check} {item.remediation}".lower()
        for word in banned:
            assert word not in text


def test_external_ssh_ranks_higher_than_internal_ssh():
    ssh_kwargs = {"port": 22, "service_name": "ssh", "product": "OpenSSH"}
    external = build_item(svc(ip="1.2.3.4", **ssh_kwargs), "auto")
    internal = build_item(svc(ip="10.0.0.5", **ssh_kwargs), "auto")
    assert external.context == "external"
    assert internal.context == "internal"
    assert external.priority == "P2"
    assert internal.priority == "P3"
    assert external.score > internal.score


def test_auto_context_is_labelled_as_assumption():
    item = build_item(svc(ip="1.2.3.4", port=22, service_name="ssh"), "auto")
    assert item.context_source == "assumed from address"
    assert "no --context given" in item.context_detail
    assert "Context assumed" in item.reason


def test_explicit_context_overrides_address_class():
    item = build_item(svc(ip="10.0.0.5", port=22, service_name="ssh"), "external")
    assert item.context == "external"
    assert item.context_source == "command line"
    assert "Context assumed" not in item.reason


def test_queue_sorted_by_score_then_host_then_port():
    services = [
        svc(ip="192.0.2.10", port=53, protocol="udp", service_name="domain"),
        svc(ip="192.0.2.10", port=22, service_name="ssh", product="OpenSSH"),
        svc(ip="192.0.2.11", port=3306, service_name="mysql", product="MySQL"),
        svc(ip="192.0.2.10", port=2375, service_name="docker", product="Docker"),
    ]
    queue = build_queue(services, "internal")
    assert [(i.port, i.primary_rule) for i in queue[:2]] == [
        (2375, "CP-DOCKER-API"),
        (3306, "DS-MYSQL"),
    ]
    assert queue[-1].primary_rule == "DN-DNS"


def test_unknown_service_falls_back_to_other_p4():
    item = build_item(svc(port=9999, service_name="", product=""), "internal")
    assert item.primary_rule == "OTHER-SERVICE"
    assert item.category == "other"
    assert item.priority == "P4"


def test_https_generic_service_is_p4_web():
    item = build_item(svc(port=443, service_name="https", product="nginx"), "internal")
    assert item.primary_rule == "WEB-HTTPS"
    assert item.priority == "P4"


def test_open_filtered_state_included_but_demoted_and_noted():
    udp_open = build_item(svc(port=161, protocol="udp", service_name="snmp"), "internal")
    udp_maybe = build_item(
        svc(port=161, protocol="udp", service_name="snmp", state="open|filtered"), "internal"
    )
    assert udp_maybe.score == udp_open.score - 15
    assert "open|filtered" in udp_maybe.reason


def test_ldap_389_matches_directory_and_cleartext_rules():
    item = build_item(svc(port=389, service_name="ldap"), "internal")
    assert set(item.rule_ids) >= {"DN-LDAP", "CL-LDAP"}
    assert item.category in {"directory-network", "cleartext-legacy"}


def test_subnet_label_ipv4_and_ipv6():
    item4 = build_item(svc(ip="192.0.2.77"), "internal")
    assert item4.subnet == "192.0.2.0/24"
    item6 = build_item(svc(ip="2001:db8:abcd:12::5"), "internal")
    assert item6.subnet == "2001:db8:abcd:12::/64"


def test_udp_row_does_not_fire_tcp_only_rules():
    for port, name, rule_id in [
        (3306, "mysql", "DS-MYSQL"),
        (22, "ssh", "RM-SSH"),
        (2375, "docker", "CP-DOCKER-API"),
        (445, "microsoft-ds", "DN-SMB"),
    ]:
        item = build_item(
            svc(port=port, protocol="udp", service_name=name,
                service_method="probed", service_conf=10),
            "internal",
        )
        assert rule_id not in item.rule_ids
    tcp_item = build_item(
        svc(port=3306, service_name="mysql", service_method="probed", service_conf=10),
        "internal",
    )
    assert tcp_item.primary_rule == "DS-MYSQL"


def test_udp_memcached_still_fires_because_it_runs_over_udp():
    item = build_item(
        svc(port=11211, protocol="udp", service_name="memcached"), "internal"
    )
    assert item.primary_rule == "DS-MEMCACHED"


def test_ftp_anon_duplicates_and_case_count_once():
    plain = build_item(svc(port=21, service_name="ftp", product="vsftpd"), "internal")
    anon = build_item(
        svc(
            port=21,
            service_name="ftp",
            product="vsftpd",
            scripts=(
                ScriptObs(id="FTP-ANON", output="Anonymous FTP login allowed"),
                ScriptObs(id="ftp-anon", output="Anonymous FTP login allowed (FTP code 230)"),
            ),
        ),
        "internal",
    )
    assert anon.rule_ids.count("SCRIPT-FTP-ANON") == 1
    assert anon.score == plain.score + 15


def test_ftp_anon_script_on_http_service_does_not_boost():
    item = build_item(
        svc(
            port=80,
            service_name="http",
            scripts=(ScriptObs(id="ftp-anon", output="Anonymous FTP login allowed"),),
        ),
        "internal",
    )
    assert "SCRIPT-FTP-ANON" not in item.rule_ids


def test_smb_signing_not_required_script_boosts_smb_item():
    plain = build_item(
        svc(port=445, service_name="microsoft-ds", product="Microsoft Windows SMB"),
        "internal",
    )
    noted = build_item(
        svc(
            port=445,
            service_name="microsoft-ds",
            product="Microsoft Windows SMB",
            scripts=(
                ScriptObs(
                    id="smb2-security-mode",
                    output="Message signing enabled but not required",
                ),
            ),
        ),
        "internal",
    )
    assert "SCRIPT-SMB-SIGNING-NOT-REQUIRED" in noted.rule_ids
    assert noted.score == plain.score + 10
    assert "signing is not required" in noted.reason


def test_smb_signing_required_script_does_not_boost():
    item = build_item(
        svc(
            port=445,
            service_name="microsoft-ds",
            product="Microsoft Windows SMB",
            scripts=(
                ScriptObs(
                    id="smb2-security-mode",
                    output="Message signing enabled and required",
                ),
            ),
        ),
        "internal",
    )
    assert "SCRIPT-SMB-SIGNING-NOT-REQUIRED" not in item.rule_ids


def test_vuln_script_reporting_not_vulnerable_is_ignored():
    item = build_item(
        svc(
            port=80,
            service_name="http",
            scripts=(
                ScriptObs(
                    id="http-vuln-cve2021-41773",
                    output="State: NOT VULNERABLE (CVE-2021-41773 patched)",
                ),
            ),
        ),
        "internal",
    )
    assert "SCRIPT-VULN-LISTED" not in item.rule_ids
    assert "CVE-2021-41773" not in item.reason


def test_documentation_range_context_is_labelled_in_auto_mode():
    item = build_item(svc(ip="192.0.2.10", port=22, service_name="ssh"), "auto")
    assert item.context == "internal"
    assert "documentation range" in item.context_detail
    assert "documentation range" in item.reason


def test_multicast_address_context_is_unknown():
    item = build_item(svc(ip="224.0.0.1", port=22, service_name="ssh"), "auto")
    assert item.context == "unknown"


def test_uppercase_tunnel_and_context_setting_are_normalised():
    tls_item = build_item(
        svc(port=21, service_name="ftp", product="vsftpd", tunnel="SSL"), "internal"
    )
    assert "CL-FTP" not in tls_item.rule_ids
    item = build_item(svc(ip="10.0.0.5", port=22, service_name="ssh"), "External")
    assert item.context == "external"
    assert item.context_source == "command line"


def test_smb_protocols_smbv1_dialect_boosts_smb_item():
    plain = build_item(
        svc(port=445, service_name="microsoft-ds", product="Microsoft Windows SMB"),
        "internal",
    )
    with_v1 = build_item(
        svc(
            port=445,
            service_name="microsoft-ds",
            product="Microsoft Windows SMB",
            scripts=(
                ScriptObs(
                    id="smb-protocols",
                    output="dialects:\n  NT LM 0.12 (SMBv1) [dangerous, but default]\n  3.11",
                ),
            ),
        ),
        "internal",
    )
    without_v1 = build_item(
        svc(
            port=445,
            service_name="microsoft-ds",
            product="Microsoft Windows SMB",
            scripts=(ScriptObs(id="smb-protocols", output="dialects:\n  2.02\n  3.11"),),
        ),
        "internal",
    )
    assert "SCRIPT-SMBV1" in with_v1.rule_ids
    assert "NT LM 0.12" in with_v1.reason
    assert with_v1.score == plain.score + 15
    assert "SCRIPT-SMBV1" not in without_v1.rule_ids


def test_ssl_enum_ciphers_weak_least_grade_boosts_but_strong_grades_do_not():
    def ssl_item(output):
        return build_item(
            svc(
                port=443,
                service_name="https",
                tunnel="ssl",
                scripts=(ScriptObs(id="ssl-enum-ciphers", output=output),),
            ),
            "internal",
        )

    weak = ssl_item("TLSv1.2:\n  least strength: F")
    assert "SCRIPT-SSL-WEAK-GRADE" in weak.rule_ids
    assert "grade of F" in weak.reason
    assert weak.score == 30  # WEB-HTTPS base 20 plus script bonus 10
    assert "SCRIPT-SSL-WEAK-GRADE" not in ssl_item("least strength: A").rule_ids
    assert "SCRIPT-SSL-WEAK-GRADE" not in ssl_item("least strength: C").rule_ids


def test_smb_signing_disabled_boosts_and_required_then_not_required_does_not():
    disabled = build_item(
        svc(
            port=445,
            service_name="microsoft-ds",
            scripts=(
                ScriptObs(id="smb2-security-mode", output="Message signing: disabled"),
            ),
        ),
        "internal",
    )
    assert "SCRIPT-SMB-SIGNING-NOT-REQUIRED" in disabled.rule_ids
    assert "signing is disabled" in disabled.reason
    mixed = build_item(
        svc(
            port=445,
            service_name="microsoft-ds",
            scripts=(
                ScriptObs(
                    id="smb2-security-mode",
                    output="Message signing enabled and required; fallback not required",
                ),
            ),
        ),
        "internal",
    )
    assert "SCRIPT-SMB-SIGNING-NOT-REQUIRED" not in mixed.rule_ids


def test_ftp_anon_over_ftps_still_boosts_ftp_item():
    item = build_item(
        svc(
            port=21,
            service_name="ftp",
            product="vsftpd",
            tunnel="ssl",
            scripts=(
                ScriptObs(id="ftp-anon", output="Anonymous FTP login allowed (FTP code 230)"),
            ),
        ),
        "internal",
    )
    assert "CL-FTP" not in item.rule_ids
    assert item.primary_rule == "TLS-SERVICE"
    assert "SCRIPT-FTP-ANON" in item.rule_ids
    assert item.score == 35


def test_ftp_anon_over_implicit_ftps_service_still_boosts():
    # Port 990 nmap reports as service "ftps" (not "ftp"); the cleartext
    # rule skips TLS rows, but anonymous login evidence still applies.
    item = build_item(
        svc(
            port=990,
            service_name="ftps",
            product="vsftpd",
            tunnel="ssl",
            scripts=(
                ScriptObs(id="ftp-anon", output="Anonymous FTP login allowed (FTP code 230)"),
            ),
        ),
        "internal",
    )
    assert "CL-FTP" not in item.rule_ids
    assert item.primary_rule == "TLS-SERVICE"
    assert "SCRIPT-FTP-ANON" in item.rule_ids
    assert item.score == 35


def test_vuln_script_with_positive_state_and_incidental_not_vulnerable_text_lists():
    item = build_item(
        svc(
            port=445,
            service_name="microsoft-ds",
            scripts=(
                ScriptObs(
                    id="smb-vuln-ms17-010",
                    output=(
                        "State: VULNERABLE\nCVE-2017-0143\n"
                        "host is not vulnerable to other checks"
                    ),
                ),
            ),
        ),
        "internal",
    )
    assert "SCRIPT-VULN-LISTED" in item.rule_ids
    assert "CVE-2017-0143" in item.reason


def test_probed_generic_http_on_product_identified_ports_does_not_fire_named_rules():
    cases = [
        (2375, "CP-DOCKER-API"),
        (9200, "DS-ELASTICSEARCH"),
        (9000, "CP-PORTAINER"),
        (8123, "DS-CLICKHOUSE"),
        (8086, "DS-INFLUXDB"),
    ]
    for port, rule_id in cases:
        item = build_item(
            svc(
                port=port,
                service_name="http",
                product="Apache httpd",
                service_method="probed",
                service_conf=10,
            ),
            "internal",
        )
        assert rule_id not in item.rule_ids
        assert item.primary_rule == "CL-HTTP"


def test_probed_product_still_fires_clickhouse_and_winrm_http_port_still_fires():
    clickhouse = build_item(
        svc(
            port=8123,
            service_name="http",
            product="ClickHouse",
            service_method="probed",
            service_conf=10,
        ),
        "internal",
    )
    assert clickhouse.primary_rule == "DS-CLICKHOUSE"
    winrm = build_item(
        svc(
            port=5985,
            service_name="http",
            product="Microsoft HTTPAPI httpd",
            service_method="probed",
            service_conf=10,
        ),
        "internal",
    )
    assert winrm.primary_rule == "RM-WINRM"


def test_port_only_masscan_reasons_do_not_claim_an_observed_service():
    http_item = build_item(svc(port=8080, source_format="masscan-json"), "internal")
    assert http_item.reason.startswith("Port, service, or product matches plain HTTP")
    assert "answers as plain HTTP" not in http_item.reason
    ssh_item = build_item(svc(port=22, source_format="masscan-json"), "internal")
    assert ssh_item.reason.startswith("Port, service, or product matches SSH")


def test_dns_and_rdp_product_patterns_are_specific_and_cover_real_products():
    bind_word = build_item(
        svc(port=9999, service_name="", product="WireGuard bind tool"), "internal"
    )
    assert "DN-DNS" not in bind_word.rule_ids
    isc_bind = build_item(svc(port=9999, service_name="", product="ISC BIND"), "internal")
    assert "DN-DNS" in isc_bind.rule_ids
    dnsmasq = build_item(svc(port=9999, service_name="", product="dnsmasq"), "internal")
    assert "DN-DNS" in dnsmasq.rule_ids
    terminal = build_item(
        svc(port=9999, service_name="", product="Microsoft Terminal Services"), "internal"
    )
    assert "RM-RDP" in terminal.rule_ids


def test_ipv4_mapped_ipv6_unwraps_for_context_and_subnet():
    item = build_item(
        svc(ip="::ffff:10.0.0.5", port=22, service_name="ssh"), "auto"
    )
    assert item.context == "internal"
    assert item.subnet == "10.0.0.0/24"
