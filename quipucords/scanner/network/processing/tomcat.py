"""Initial processing of raw shell output from Ansible tomcat role."""

import logging
import re

from scanner.network.processing import process, util

logger = logging.getLogger(__name__)

FIND_WARNING = (
    "find: WARNING: Hard link count is wrong for /proc: this may"
    " be a bug in your filesystem driver."
)

# Regex to strip ANSI escape sequences (CSI sequences and OSC sequences)
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def _strip_ansi(text):
    """Remove ANSI/OSC terminal escape codes from a string."""
    if not isinstance(text, str):
        return text
    return _ANSI_RE.sub("", text)


# NOTE: tomcat_home_candidates is set via set_fact (combined list) and
# bypasses the processing pipeline — no Processor needed.


class ProcessTomcatRunningProcesses(process.Processor):
    """Process ps output for running Tomcat processes."""

    KEY = "tomcat_running_processes"
    RETURN_CODE_ANY = True

    @staticmethod
    def process(output, dependencies=None):
        """Return list of process lines."""
        result = []
        for line in output.get("stdout_lines", []):
            stripped = _strip_ansi(line.strip())
            if stripped and "grep" not in stripped.split()[0]:
                result.append(stripped)
        return result


class ProcessTomcatJvmVersion(process.Processor):
    """Process JVM version output for Tomcat processes."""

    KEY = "tomcat_jvm_version"
    RETURN_CODE_ANY = True

    @staticmethod
    def process(output, dependencies=None):
        """Return raw JVM version info."""
        lines = output.get("stdout_lines", [])
        return [_strip_ansi(line.strip()) for line in lines if _strip_ansi(line.strip())]


class ProcessTomcatListenPorts(process.Processor):
    """Process listen port output for Tomcat processes."""

    KEY = "tomcat_listen_ports"
    RETURN_CODE_ANY = True

    @staticmethod
    def process(output, dependencies=None):
        """Return raw port info."""
        lines = output.get("stdout_lines", [])
        return [_strip_ansi(line.strip()) for line in lines if _strip_ansi(line.strip())]


# NOTE: tomcat_version is set via set_fact (combined list) and
# bypasses the processing pipeline — no Processor needed.


class _AnsiStrippingPassthroughProcessor(util.StdoutPassthroughProcessor):
    """StdoutPassthroughProcessor that strips ANSI escape codes."""

    KEY = None

    @staticmethod
    def process_item(item):
        """Strip ANSI from stdout passthrough."""
        if item["rc"] != 0:
            return False
        content = item.get("stdout", "").strip()
        if not content:
            return False
        return _strip_ansi(content)


class ProcessTomcatServerXml(_AnsiStrippingPassthroughProcessor):
    """Process the output of capturing server.xml."""

    KEY = "tomcat_server_xml"


class ProcessTomcatContextXml(_AnsiStrippingPassthroughProcessor):
    """Process the output of capturing context.xml."""

    KEY = "tomcat_context_xml"


class ProcessTomcatCatalinaProperties(_AnsiStrippingPassthroughProcessor):
    """Process the output of capturing catalina.properties."""

    KEY = "tomcat_catalina_properties"


class ProcessTomcatSetenvSh(_AnsiStrippingPassthroughProcessor):
    """Process the output of capturing setenv.sh."""

    KEY = "tomcat_setenv_sh"


class ProcessTomcatLoggingProperties(_AnsiStrippingPassthroughProcessor):
    """Process the output of capturing logging.properties."""

    KEY = "tomcat_logging_properties"


class ProcessTomcatUsersXml(_AnsiStrippingPassthroughProcessor):
    """Process tomcat-users.xml with redacted passwords."""

    KEY = "tomcat_users_xml"


class ProcessTomcatHostContextXmls(_AnsiStrippingPassthroughProcessor):
    """Process per-host context descriptor file listing."""

    KEY = "tomcat_host_context_xmls"


class ProcessTomcatDeployedApps(process.Processor):
    """Process deployed application listing."""

    KEY = "tomcat_deployed_apps"
    RETURN_CODE_ANY = True

    @staticmethod
    def process(output, dependencies=None):
        """Parse the structured app listing."""
        results = output.get("results", [])
        apps = []
        for item in results:
            base = _strip_ansi(item.get("item", ""))
            for line in item.get("stdout_lines", []):
                line = _strip_ansi(line.strip())
                if not line:
                    continue
                parts = line.split("|")
                if len(parts) >= 5:
                    apps.append(
                        {
                            "base": base,
                            "type": parts[0],
                            "name": parts[1],
                            "path": parts[2],
                            "packaging": parts[3],
                            "size_bytes": parts[4],
                        }
                    )
        return apps


class ProcessTomcatAppWebXml(_AnsiStrippingPassthroughProcessor):
    """Process per-app web.xml content."""

    KEY = "tomcat_app_web_xml"


class ProcessTomcatAppPomXml(_AnsiStrippingPassthroughProcessor):
    """Process per-app pom.xml content."""

    KEY = "tomcat_app_pom_xml"


class ProcessTomcatAppPomProperties(_AnsiStrippingPassthroughProcessor):
    """Process per-app pom.properties content."""

    KEY = "tomcat_app_pom_properties"


class ProcessTomcatAppLibJars(_AnsiStrippingPassthroughProcessor):
    """Process per-app WEB-INF/lib jar listing."""

    KEY = "tomcat_app_lib_jars"


class ProcessTomcatAppSpringConfig(_AnsiStrippingPassthroughProcessor):
    """Process per-app Spring Boot configuration."""

    KEY = "tomcat_app_spring_config"


class ProcessTomcatKeystoreCandidates(_AnsiStrippingPassthroughProcessor):
    """Process keystore file listing."""

    KEY = "tomcat_keystore_candidates"


class ProcessTomcatKeystoreListings(_AnsiStrippingPassthroughProcessor):
    """Process keytool listing output."""

    KEY = "tomcat_keystore_listings"
