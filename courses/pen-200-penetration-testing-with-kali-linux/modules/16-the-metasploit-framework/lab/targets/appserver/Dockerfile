# PEN-200 Module 16 - intentionally weak Apache Tomcat 9 app server (LAB ONLY)
#
# Weaknesses baked in on purpose, all confined to this container:
#   * the Manager app is deployed and its localhost-only address filter removed,
#     so it answers remote requests (default Tomcat blocks this);
#   * a management user `admin` exists with the weak password `tomcat` and both
#     manager-gui + manager-script roles, so Metasploit's tomcat_mgr_* modules
#     can authenticate and deploy a WAR -> remote code execution.
#
# tomcat:9.0-jdk17-temurin is a rolling tag: it moves as Tomcat ships 9.0.x
# patches. For a byte-for-byte reproducible build, pin a digest, e.g.:
#   docker image inspect --format '{{index .RepoDigests 0}}' tomcat:9.0-jdk17-temurin
# then replace the FROM line with  tomcat:9.0-jdk17-temurin@sha256:<digest>.
FROM tomcat:9.0-jdk17-temurin

# The official image ships the stock webapps under webapps.dist and starts with
# an empty webapps/. Restore the Manager (and host-manager) so they are served.
RUN cp -r /usr/local/tomcat/webapps.dist/manager      /usr/local/tomcat/webapps/manager \
 && cp -r /usr/local/tomcat/webapps.dist/host-manager /usr/local/tomcat/webapps/host-manager

# Weak management credentials and roles.
COPY tomcat-users.xml /usr/local/tomcat/conf/tomcat-users.xml

# Remove the RemoteAddrValve so the Manager answers remote clients (LAB ONLY).
COPY manager-context.xml /usr/local/tomcat/webapps/manager/META-INF/context.xml

# Post-exploitation targets:
#  * a file flag you read once you have code execution on this host;
#  * an environment-variable flag you recover with a Metasploit post module.
RUN mkdir -p /opt/flags \
 && echo 'PEN200-M16-USER{tomcat_mgr_upload_rce}' > /opt/flags/user.txt \
 && chmod 644 /opt/flags/user.txt
ENV PEN200_M16_POST_FLAG=PEN200-M16-POST{env_dump_via_post_module}

EXPOSE 8080
