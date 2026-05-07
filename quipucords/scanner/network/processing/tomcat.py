"""Initial processing of raw shell output from Ansible tomcat role."""

import logging

from scanner.network.processing import process, util

logger = logging.getLogger(__name__)

FIND_WARNING = (
    "find: WARNING: Hard link count is wrong for /proc: this may"
    " be a bug in your filesystem driver."
)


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
            stripped = line.strip()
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
        return [line.strip() for line in lines if line.strip()]


class ProcessTomcatListenPorts(process.Processor):
    """Process listen port output for Tomcat processes."""

    KEY = "tomcat_listen_ports"
    RETURN_CODE_ANY = True

    @staticmethod
    def process(output, dependencies=None):
        """Return raw port info."""
        lines = output.get("stdout_lines", [])
        return [line.strip() for line in lines if line.strip()]


# NOTE: tomcat_version is set via set_fact (combined list) and
# bypasses the processing pipeline — no Processor needed.


class ProcessTomcatServerXml(util.StdoutPassthroughProcessor):
    """Process the output of capturing server.xml."""

    KEY = "tomcat_server_xml"


class ProcessTomcatContextXml(util.StdoutPassthroughProcessor):
    """Process the output of capturing context.xml."""

    KEY = "tomcat_context_xml"


class ProcessTomcatCatalinaProperties(util.StdoutPassthroughProcessor):
    """Process the output of capturing catalina.properties."""

    KEY = "tomcat_catalina_properties"


class ProcessTomcatSetenvSh(util.StdoutPassthroughProcessor):
    """Process the output of capturing setenv.sh."""

    KEY = "tomcat_setenv_sh"


class ProcessTomcatLoggingProperties(util.StdoutPassthroughProcessor):
    """Process the output of capturing logging.properties."""

    KEY = "tomcat_logging_properties"


class ProcessTomcatUsersXml(util.StdoutPassthroughProcessor):
    """Process tomcat-users.xml with redacted passwords."""

    KEY = "tomcat_users_xml"


class ProcessTomcatHostContextXmls(util.StdoutPassthroughProcessor):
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
            base = item.get("item", "")
            for line in item.get("stdout_lines", []):
                line = line.strip()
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


class ProcessTomcatAppWebXml(util.StdoutPassthroughProcessor):
    """Process per-app web.xml content."""

    KEY = "tomcat_app_web_xml"


class ProcessTomcatAppPomXml(util.StdoutPassthroughProcessor):
    """Process per-app pom.xml content."""

    KEY = "tomcat_app_pom_xml"


class ProcessTomcatAppPomProperties(util.StdoutPassthroughProcessor):
    """Process per-app pom.properties content."""

    KEY = "tomcat_app_pom_properties"


class ProcessTomcatAppLibJars(util.StdoutPassthroughProcessor):
    """Process per-app WEB-INF/lib jar listing."""

    KEY = "tomcat_app_lib_jars"


class ProcessTomcatAppSpringConfig(util.StdoutPassthroughProcessor):
    """Process per-app Spring Boot configuration."""

    KEY = "tomcat_app_spring_config"


class ProcessTomcatKeystoreCandidates(util.StdoutPassthroughProcessor):
    """Process keystore file listing."""

    KEY = "tomcat_keystore_candidates"


class ProcessTomcatKeystoreListings(util.StdoutPassthroughProcessor):
    """Process keytool listing output."""

    KEY = "tomcat_keystore_listings"
