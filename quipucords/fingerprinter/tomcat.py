"""Ingests raw facts to determine the status of Apache Tomcat on system."""

import logging
import re
import xml.etree.ElementTree as ET

from api.models import Product
from fingerprinter.constants import META_DATA_KEY, PRESENCE_KEY
from fingerprinter.utils import generate_raw_fact_members

logger = logging.getLogger(__name__)

NAME = "name"
PRODUCT = "Apache Tomcat"
VERSION_KEY = "version"
RAW_FACT_KEY = "raw_fact_key"

# Regex to strip ANSI escape sequences (CSI sequences and OSC sequences)
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def _strip_ansi(text):
    """Remove ANSI/OSC terminal escape sequences from a string.

    :param text: input string (or non-string, returned as-is)
    :returns: cleaned string with escape codes removed
    """
    if not isinstance(text, str):
        return text
    return _ANSI_RE.sub("", text)

# Fact keys from the tomcat Ansible role
TOMCAT_HOME_CANDIDATES = "tomcat_home_candidates"
TOMCAT_RUNNING_PROCESSES = "tomcat_running_processes"
TOMCAT_JVM_VERSION = "tomcat_jvm_version"
TOMCAT_LISTEN_PORTS = "tomcat_listen_ports"
TOMCAT_VERSION = "tomcat_version"
TOMCAT_SERVER_XML = "tomcat_server_xml"
TOMCAT_CONTEXT_XML = "tomcat_context_xml"
TOMCAT_CATALINA_PROPERTIES = "tomcat_catalina_properties"
TOMCAT_SETENV_SH = "tomcat_setenv_sh"
TOMCAT_USERS_XML = "tomcat_users_xml"
TOMCAT_HOST_CONTEXT_XMLS = "tomcat_host_context_xmls"
TOMCAT_DEPLOYED_APPS = "tomcat_deployed_apps"
TOMCAT_APP_WEB_XML = "tomcat_app_web_xml"
TOMCAT_APP_POM_XML = "tomcat_app_pom_xml"
TOMCAT_APP_POM_PROPERTIES = "tomcat_app_pom_properties"
TOMCAT_APP_LIB_JARS = "tomcat_app_lib_jars"
TOMCAT_APP_SPRING_CONFIG = "tomcat_app_spring_config"
TOMCAT_KEYSTORE_CANDIDATES = "tomcat_keystore_candidates"
TOMCAT_KEYSTORE_LISTINGS = "tomcat_keystore_listings"

# Version extraction patterns
VERSION_RE = re.compile(r"(\d+\.\d+\.\d+(?:\.\d+)?)")
SERVER_VERSION_RE = re.compile(
    r"Server\s+(?:version|number):\s*(?:Apache Tomcat/)?([\d.]+)"
)
IMPL_VERSION_RE = re.compile(r"Implementation-Version:\s*([\d.]+)")
RELEASE_NOTES_RE = re.compile(
    r"(?:Apache Tomcat|Tomcat)\s+Version\s+([\d.]+)", re.IGNORECASE
)

# Maven POM namespace
POM_NS = "{http://maven.apache.org/POM/4.0.0}"

# Default ports that do not count as non-standard
DEFAULT_CONNECTOR_PORTS = {"8080", "8443", "8009"}
DEFAULT_SHUTDOWN_PORT = "8005"


def _extract_versions(raw_versions):
    """Extract normalized version strings from raw version data.

    :param raw_versions: list of version-related output lines
    :returns: list of version strings like ["9.0.65"]
    """
    versions = set()
    if not raw_versions:
        return []
    for line in raw_versions:
        if not isinstance(line, str):
            continue
        line = _strip_ansi(line)
        if not line.strip():
            continue
        for pattern in (SERVER_VERSION_RE, IMPL_VERSION_RE, RELEASE_NOTES_RE):
            match = pattern.search(line)
            if match:
                versions.add(match.group(1))
                break
        else:
            # Fallback: try to find any version-like string
            match = VERSION_RE.search(line)
            if match:
                versions.add(match.group(1))
    return sorted(versions)


def _parse_server_xml(content):
    """Parse server.xml content and extract configuration details.

    :param content: string content of server.xml
    :returns: dict with connectors, hosts, shutdown_port, etc.
    """
    result = {
        "connectors": [],
        "hosts": [],
        "shutdown_port": None,
        "realms": [],
        "valves": [],
        "jndi_global_resources": [],
    }
    if not content or not isinstance(content, str):
        return result

    content = _strip_ansi(content)

    try:
        root = ET.fromstring(content)
    except ET.ParseError:
        logger.debug("Failed to parse server.xml as XML")
        return result

    # Server shutdown port
    shutdown_port = root.get("port")
    if shutdown_port:
        result["shutdown_port"] = shutdown_port

    # Connectors
    for connector in root.iter("Connector"):
        conn_info = {}
        for attr in (
            "port",
            "protocol",
            "scheme",
            "secure",
            "SSLEnabled",
            "keystoreFile",
            "keystoreType",
            "keystorePass",
            "sslProtocol",
            "clientAuth",
            "maxThreads",
            "connectionTimeout",
            "redirectPort",
        ):
            val = connector.get(attr)
            if val is not None:
                # Redact keystore password
                if attr == "keystorePass":
                    conn_info[attr] = "[REDACTED]"
                else:
                    conn_info[attr] = val
        result["connectors"].append(conn_info)

    # Hosts
    for host in root.iter("Host"):
        host_info = {
            "name": host.get("name", ""),
            "appBase": host.get("appBase", ""),
            "autoDeploy": host.get("autoDeploy", ""),
        }
        contexts = []
        for context in host.iter("Context"):
            ctx = {
                "docBase": context.get("docBase", ""),
                "path": context.get("path", ""),
            }
            contexts.append(ctx)
        host_info["contexts"] = contexts
        result["hosts"].append(host_info)

    # Realms
    for realm in root.iter("Realm"):
        realm_info = {
            "className": realm.get("className", ""),
        }
        result["realms"].append(realm_info)

    # Valves
    for valve in root.iter("Valve"):
        valve_info = {
            "className": valve.get("className", ""),
        }
        result["valves"].append(valve_info)

    # Global JNDI resources
    for resource in root.iter("Resource"):
        res_info = {}
        for attr in ("name", "type", "factory", "auth", "driverClassName", "url"):
            val = resource.get(attr)
            if val is not None:
                res_info[attr] = val
        if res_info:
            result["jndi_global_resources"].append(res_info)

    return result


def _parse_pom_xml(content):
    """Parse pom.xml content and extract Maven coordinates.

    :param content: string content of a pom.xml file
    :returns: dict with groupId, artifactId, version or empty dict
    """
    if not content or not isinstance(content, str):
        return {}

    try:
        root = ET.fromstring(content)
    except ET.ParseError:
        # Fallback to regex extraction
        return _parse_pom_xml_regex(content)

    coords = {}
    # Try with and without namespace
    for ns_prefix in (POM_NS, ""):
        group_el = root.find(f"{ns_prefix}groupId")
        artifact_el = root.find(f"{ns_prefix}artifactId")
        version_el = root.find(f"{ns_prefix}version")

        if group_el is not None and group_el.text:
            coords["groupId"] = group_el.text.strip()
        if artifact_el is not None and artifact_el.text:
            coords["artifactId"] = artifact_el.text.strip()
        if version_el is not None and version_el.text:
            coords["version"] = version_el.text.strip()

        if coords:
            break

    # If no version at root level, check parent
    if "version" not in coords:
        for ns_prefix in (POM_NS, ""):
            parent = root.find(f"{ns_prefix}parent")
            if parent is not None:
                version_el = parent.find(f"{ns_prefix}version")
                if version_el is not None and version_el.text:
                    coords["version"] = version_el.text.strip()
                    break

    return coords


def _parse_pom_xml_regex(content):
    """Fallback pom.xml parsing via regex.

    :param content: string content of pom.xml
    :returns: dict with groupId, artifactId, version
    """
    coords = {}
    for tag in ("groupId", "artifactId", "version"):
        match = re.search(rf"<{tag}>([^<]+)</{tag}>", content)
        if match:
            coords[tag] = match.group(1).strip()
    return coords


def _parse_multi_section_output(content, marker_prefix="===APP:"):
    """Parse output that uses ===APP:name=== delimiters into a dict.

    :param content: string with delimited sections
    :param marker_prefix: prefix for section markers
    :returns: dict mapping section key to content string
    """
    sections = {}
    if not content or not isinstance(content, str):
        return sections

    content = _strip_ansi(content)
    current_key = None
    current_lines = []

    for line in content.split("\n"):
        if line.startswith(marker_prefix) and line.endswith("==="):
            if current_key is not None:
                sections[current_key] = "\n".join(current_lines)
            current_key = line.strip("=").strip()
            current_lines = []
        elif current_key is not None:
            current_lines.append(line)

    if current_key is not None:
        sections[current_key] = "\n".join(current_lines)

    return sections


def _parse_web_xml(content):
    """Parse web.xml to extract servlets, filters, listeners.

    :param content: string content of web.xml
    :returns: dict with servlets, filters, listeners, context_param_keys
    """
    result = {
        "servlets": [],
        "filters": [],
        "listeners": [],
        "context_param_keys": [],
    }
    if not content or not isinstance(content, str):
        return result

    try:
        root = ET.fromstring(content)
    except ET.ParseError:
        return result

    # Handle namespace
    ns = ""
    match = re.match(r"\{(.+)\}", root.tag)
    if match:
        ns = "{%s}" % match.group(1)

    for servlet in root.iter(f"{ns}servlet"):
        name_el = servlet.find(f"{ns}servlet-name")
        class_el = servlet.find(f"{ns}servlet-class")
        result["servlets"].append(
            {
                "name": name_el.text.strip() if name_el is not None and name_el.text else "",
                "class": class_el.text.strip() if class_el is not None and class_el.text else "",
            }
        )

    for filt in root.iter(f"{ns}filter"):
        name_el = filt.find(f"{ns}filter-name")
        class_el = filt.find(f"{ns}filter-class")
        result["filters"].append(
            {
                "name": name_el.text.strip() if name_el is not None and name_el.text else "",
                "class": class_el.text.strip() if class_el is not None and class_el.text else "",
            }
        )

    for listener in root.iter(f"{ns}listener"):
        class_el = listener.find(f"{ns}listener-class")
        if class_el is not None and class_el.text:
            result["listeners"].append(class_el.text.strip())

    for param in root.iter(f"{ns}context-param"):
        name_el = param.find(f"{ns}param-name")
        if name_el is not None and name_el.text:
            result["context_param_keys"].append(name_el.text.strip())

    return result


def _compute_flags(server_config, facts, catalina_bases):
    """Compute the lift-and-shift flags block.

    :param server_config: parsed server.xml dict
    :param facts: raw facts dict
    :param catalina_bases: list of CATALINA_BASE paths
    :returns: dict of boolean flags
    """
    flags = {
        "keystore_outside_catalina_base": False,
        "webapps_outside_catalina_base": False,
        "setenv_sh_present": False,
        "non_default_shutdown_port": False,
        "non_default_connector_ports": False,
        "manager_app_enabled": False,
        "tomcat_users_xml_has_credentials": False,
        "multiple_hosts_configured": False,
        "multiple_contexts_per_host": False,
        "jvm_args_reference_external_paths": False,
        "spring_boot_in_war": False,
        "jws_host": False,
    }

    # setenv.sh present
    setenv_data = facts.get(TOMCAT_SETENV_SH)
    if setenv_data and isinstance(setenv_data, dict):
        for _base, content in setenv_data.items():
            if content and content is not False:
                flags["setenv_sh_present"] = True
                break
    elif setenv_data and isinstance(setenv_data, str) and setenv_data.strip():
        flags["setenv_sh_present"] = True

    # Shutdown port
    if server_config.get("shutdown_port"):
        if server_config["shutdown_port"] != DEFAULT_SHUTDOWN_PORT:
            flags["non_default_shutdown_port"] = True

    # Connector ports
    for conn in server_config.get("connectors", []):
        port = conn.get("port", "")
        if port and port not in DEFAULT_CONNECTOR_PORTS:
            flags["non_default_connector_ports"] = True
            break

    # Keystore outside catalina base
    for conn in server_config.get("connectors", []):
        ks_file = conn.get("keystoreFile", "")
        if ks_file and ks_file.startswith("/"):
            inside = False
            for base in catalina_bases:
                if ks_file.startswith(base + "/"):
                    inside = True
                    break
            if not inside:
                flags["keystore_outside_catalina_base"] = True
                break

    # Webapps outside catalina base
    for host in server_config.get("hosts", []):
        app_base = host.get("appBase", "")
        if app_base and app_base.startswith("/"):
            inside = False
            for base in catalina_bases:
                if app_base.startswith(base + "/"):
                    inside = True
                    break
            if not inside:
                flags["webapps_outside_catalina_base"] = True
                break

    # Multiple hosts
    if len(server_config.get("hosts", [])) > 1:
        flags["multiple_hosts_configured"] = True

    # Multiple contexts per host
    host_context_data = facts.get(TOMCAT_HOST_CONTEXT_XMLS)
    if host_context_data and isinstance(host_context_data, dict):
        for _base, content in host_context_data.items():
            if content and isinstance(content, str):
                xml_files = [
                    line for line in content.strip().split("\n")
                    if line.strip().endswith(".xml")
                ]
                if len(xml_files) > 1:
                    flags["multiple_contexts_per_host"] = True
                    break

    # Manager app enabled
    deployed = facts.get(TOMCAT_DEPLOYED_APPS, [])
    if isinstance(deployed, list):
        for app in deployed:
            app_name = app.get("name", "") if isinstance(app, dict) else ""
            if app_name in ("manager", "host-manager"):
                flags["manager_app_enabled"] = True
                break

    # tomcat_users_xml_has_credentials
    users_xml_data = facts.get(TOMCAT_USERS_XML)
    if users_xml_data and isinstance(users_xml_data, dict):
        for _base, content in users_xml_data.items():
            if content and isinstance(content, str) and "HAS_CREDENTIALS=" in content:
                for line in content.split("\n"):
                    if line.startswith("HAS_CREDENTIALS="):
                        try:
                            count = int(line.split("=", 1)[1].strip())
                            if count > 0:
                                flags["tomcat_users_xml_has_credentials"] = True
                        except (ValueError, IndexError):
                            pass

    # Spring Boot in WAR
    spring_config = facts.get(TOMCAT_APP_SPRING_CONFIG)
    if spring_config and isinstance(spring_config, dict):
        for _base, content in spring_config.items():
            if content and content is not False:
                flags["spring_boot_in_war"] = True
                break

    # JVM args reference external paths
    processes = facts.get(TOMCAT_RUNNING_PROCESSES, [])
    if isinstance(processes, list):
        for proc_line in processes:
            if not isinstance(proc_line, str):
                continue
            for arg in proc_line.split():
                if arg.startswith("-D") and "=" in arg:
                    val = arg.split("=", 1)[1]
                    if val.startswith("/"):
                        external = True
                        for base in catalina_bases:
                            if val.startswith(base + "/"):
                                external = False
                                break
                        # Also exclude JAVA_HOME paths
                        if val.startswith("/usr/") or val.startswith("/etc/"):
                            external = False
                        if external:
                            flags["jvm_args_reference_external_paths"] = True
                            break

    # JWS host - check if JWS facts are present
    jws_version = facts.get("jws_version")
    jws_rpm = facts.get("jws_installed_with_rpm")
    jws_cert = facts.get("jws_has_cert")
    if jws_version or jws_rpm or jws_cert:
        flags["jws_host"] = True

    return flags


def _build_deployments(facts):
    """Build the deployments metadata from raw facts.

    :param facts: raw facts dict
    :returns: list of deployment dicts
    """
    deployments = []
    deployed_apps = facts.get(TOMCAT_DEPLOYED_APPS, [])
    if not isinstance(deployed_apps, list):
        return deployments

    # Parse per-app data from multi-section outputs
    app_web_xmls = {}
    app_pom_xmls = {}
    app_lib_jars_map = {}
    app_spring_configs = {}

    for fact_key, target_dict, marker in (
        (TOMCAT_APP_WEB_XML, app_web_xmls, "===APP:"),
        (TOMCAT_APP_POM_XML, app_pom_xmls, "===APP:"),
        (TOMCAT_APP_LIB_JARS, app_lib_jars_map, "===APP:"),
        (TOMCAT_APP_SPRING_CONFIG, app_spring_configs, "===APP:"),
    ):
        raw_data = facts.get(fact_key)
        if raw_data and isinstance(raw_data, dict):
            for _base, content in raw_data.items():
                if content and isinstance(content, str):
                    sections = _parse_multi_section_output(content, marker)
                    target_dict.update(sections)

    for app in deployed_apps:
        if not isinstance(app, dict):
            continue
        app_name = app.get("name", "")
        dep = {
            "base": app.get("base", ""),
            "name": app_name,
            "path": app.get("path", ""),
            "packaging": app.get("packaging", ""),
            "size_bytes": app.get("size_bytes", "0"),
        }

        # web.xml
        web_key = f"APP:{app_name}"
        web_content = app_web_xmls.get(web_key, "")
        dep["web_xml"] = _parse_web_xml(web_content) if web_content else {}

        # pom.xml / maven coordinates
        maven_coords = []
        for key, content in app_pom_xmls.items():
            if key.startswith(f"APP:{app_name} POM:"):
                coords = _parse_pom_xml(content)
                if coords:
                    maven_coords.append(coords)
        dep["maven_coordinates"] = maven_coords

        # lib jars
        jar_key = f"APP:{app_name}"
        jar_content = app_lib_jars_map.get(jar_key, "")
        dep["lib_jars"] = [
            j.strip() for j in jar_content.split("\n")
            if j.strip() and j.strip().endswith(".jar")
        ] if jar_content else []

        # Spring Boot detection
        spring_found = False
        for key in app_spring_configs:
            if key.startswith(f"APP:{app_name} FILE:"):
                spring_found = True
                break
        dep["spring_boot_in_war"] = spring_found

        deployments.append(dep)

    return deployments


def _build_runtime(facts):
    """Build runtime metadata from raw facts.

    :param facts: raw facts dict
    :returns: dict with runtime info
    """
    runtime = {
        "processes": [],
        "jvm_version_info": [],
        "listen_ports": [],
    }

    processes = facts.get(TOMCAT_RUNNING_PROCESSES, [])
    if isinstance(processes, list):
        runtime["processes"] = processes

    jvm_info = facts.get(TOMCAT_JVM_VERSION, [])
    if isinstance(jvm_info, list):
        runtime["jvm_version_info"] = jvm_info

    ports = facts.get(TOMCAT_LISTEN_PORTS, [])
    if isinstance(ports, list):
        runtime["listen_ports"] = ports

    return runtime


def _build_keystores(facts, server_config, catalina_bases):
    """Build keystore metadata from raw facts.

    :param facts: raw facts dict
    :param server_config: parsed server.xml dict
    :param catalina_bases: list of catalina base paths
    :returns: list of keystore dicts
    """
    keystores = []
    ks_data = facts.get(TOMCAT_KEYSTORE_CANDIDATES)
    if not ks_data or not isinstance(ks_data, dict):
        return keystores

    # Collect keystore paths referenced in server.xml
    server_xml_ks_paths = set()
    for conn in server_config.get("connectors", []):
        ks_file = conn.get("keystoreFile", "")
        if ks_file:
            server_xml_ks_paths.add(ks_file)

    for _base, content in ks_data.items():
        if not content or not isinstance(content, str):
            continue
        for line in content.strip().split("\n"):
            path = line.strip()
            if not path:
                continue
            ks_info = {
                "path": path,
                "exists": True,
                "referenced_by_server_xml": path in server_xml_ks_paths,
            }

            # Determine location class
            inside_base = False
            for base in catalina_bases:
                if path.startswith(base + "/conf/"):
                    ks_info["location_class"] = "in_conf"
                    inside_base = True
                    break
                elif path.startswith(base + "/"):
                    ks_info["location_class"] = "in_base"
                    inside_base = True
                    break
            if not inside_base:
                if path.startswith("/"):
                    ks_info["location_class"] = "absolute_external"
                else:
                    ks_info["location_class"] = "in_base"

            keystores.append(ks_info)

    return keystores


def detect_tomcat(source, facts):
    """Detect if Apache Tomcat is present based on system facts.

    :param source: The raw json source of the facts
    :param facts: facts for a system
    :returns: dictionary defining the product presence
    """
    product_dict = {"name": PRODUCT}
    product_dict[PRESENCE_KEY] = Product.ABSENT

    metadata = {
        "server_id": source["server_id"],
        "source_name": source["source_name"],
        "source_type": source["source_type"],
    }

    raw_facts = {}

    # Gather facts — strip ANSI from list entries
    home_candidates = facts.get(TOMCAT_HOME_CANDIDATES, [])
    if isinstance(home_candidates, list):
        home_candidates = [
            _strip_ansi(h) for h in home_candidates
            if isinstance(h, str) and _strip_ansi(h).startswith("/")
        ]
    running_processes = facts.get(TOMCAT_RUNNING_PROCESSES, [])
    if isinstance(running_processes, list):
        running_processes = [_strip_ansi(p) for p in running_processes if isinstance(p, str)]
    version_data = facts.get(TOMCAT_VERSION, [])

    versions = _extract_versions(version_data) if version_data else []
    product_dict[VERSION_KEY] = versions

    catalina_bases = home_candidates if isinstance(home_candidates, list) else []

    # Determine presence
    if isinstance(running_processes, list) and running_processes:
        product_dict[PRESENCE_KEY] = Product.PRESENT
        raw_facts[TOMCAT_RUNNING_PROCESSES] = running_processes
    elif versions:
        product_dict[PRESENCE_KEY] = Product.PRESENT
        raw_facts[TOMCAT_VERSION] = version_data
    elif isinstance(home_candidates, list) and home_candidates:
        product_dict[PRESENCE_KEY] = Product.POTENTIAL
        raw_facts[TOMCAT_HOME_CANDIDATES] = home_candidates

    # Parse server.xml for the first available instance
    server_config = {}
    server_xml_data = facts.get(TOMCAT_SERVER_XML)
    if server_xml_data and isinstance(server_xml_data, dict):
        for _base, content in server_xml_data.items():
            if content and content is not False and isinstance(content, str):
                # Skip ANSI-junk keys (keys that don't look like paths)
                clean_base = _strip_ansi(_base) if isinstance(_base, str) else ""
                if clean_base and not clean_base.startswith("/"):
                    continue
                server_config = _parse_server_xml(content)
                raw_facts[TOMCAT_SERVER_XML] = True
                break
    elif server_xml_data and isinstance(server_xml_data, str):
        server_config = _parse_server_xml(server_xml_data)
        if server_config.get("connectors"):
            raw_facts[TOMCAT_SERVER_XML] = True

    # Build rich metadata
    metadata["server_config"] = server_config
    metadata["deployments"] = _build_deployments(facts)
    metadata["runtime"] = _build_runtime(facts)
    metadata["keystores"] = _build_keystores(facts, server_config, catalina_bases)
    metadata["flags"] = _compute_flags(server_config, facts, catalina_bases)

    raw_facts_str = generate_raw_fact_members(raw_facts)
    metadata[RAW_FACT_KEY] = raw_facts_str
    product_dict[META_DATA_KEY] = metadata

    return product_dict
