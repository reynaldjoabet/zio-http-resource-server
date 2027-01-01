# The image of the server, for amd64 and arm64.
#
# Build it with sbt, not with `docker build .`: `Docker/publishLocal` first puts the files that are copied here (libs,
# crypto, app, migrations) next to a copy of this file. See `imageSettings` in build.sbt.
#
# The base images are named by tag and digest. Dependabot proposes the new ones.

# A Java with only the modules that the server uses. When a library needs another one, the server fails with
# NoClassDefFoundError; `jdeps -s` on the jars shows which. jdk.jcmd is there for people: `jcmd` looks into a running
# server, for its threads and memory. The PostgreSQL driver also names java.desktop, but only for its type PGpoint
FROM eclipse-temurin:25-jdk-noble@sha256:4b8048a40721206a8880e8cd3a6a699fb3d94be4afb5c8ff587bbd8b303149a1 AS java
RUN jlink \
    --add-modules java.logging,java.management,java.naming,java.net.http,java.security.jgss,java.sql,java.xml \
    --add-modules jdk.jcmd,jdk.jfr,jdk.management,jdk.unsupported \
    --generate-cds-archive \
    --no-header-files \
    --no-man-pages \
    --output /java \
    && awk '/^jdk\.tls\.disabledAlgorithms=/ { in_prop=1 } in_prop && !/\\$/ { print $0 ", CBC"; in_prop=0; next } { print }' \
      /java/conf/security/java.security > /java/conf/security/java.security.tmp \
    && mv /java/conf/security/java.security.tmp /java/conf/security/java.security \
    && grep -q ', CBC$' /java/conf/security/java.security

# Not Alpine, where the native crypto library cannot run. The digest can be some weeks old, so add the security updates
# since then: build.sbt makes Docker repeat this stage each time. No program may take the rights of another user (setuid)
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS system
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/* /var/log/* \
    && find / -xdev -type f -perm /6000 -exec chmod a-s {} + \
    && groupadd --gid 1001 app \
    && useradd --uid 1001 --gid app --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin app

FROM system
# Chosen by Docker: amd64 or arm64
ARG TARGETARCH
ENV JAVA_HOME=/opt/java PATH=/opt/java/bin:$PATH LANG=C.UTF-8
COPY --from=java /java /opt/java

# Everything belongs to root, so the server cannot change its own code. What changes least comes first, so that a new
# version of the server is a small download
WORKDIR /opt/docker
# The jars of other projects, such as ZIO, which sbt collects in `libs`
COPY --chmod=u=rwX,go=rX libs lib
COPY --chmod=u=rwX,go=rX crypto/$TARGETARCH lib
# For the job that runs them, so that the image always has the migrations that its version needs
COPY --chmod=u=rwX,go=rX migrations migrations
COPY --chmod=u=rwX,go=rX app lib

ARG VERSION
LABEL org.opencontainers.image.title="zio-http-resource-server" \
      org.opencontainers.image.version="$VERSION"

# The API and the metrics
EXPOSE 8080 9464

# The number, because Kubernetes cannot tell from a name that it is not root
USER 1001:1001

# Java is the first process, so it gets the signal to stop. More options go in JDK_JAVA_OPTIONS.
# MaxRAMPercentage: of the memory limit. The rest is for threads, Netty's buffers and the native library
# MaxDirectMemorySize: for Netty's buffers. Without it they could take as much again as the objects
# UseG1GC: Java itself takes SerialGC below 1792 MB or 2 processors, which stops the server for longer
# ExitOnOutOfMemoryError: to be started again, and not go on half working
# tls.client.protocols: for calls to the authorization server, the database and the collector. They must support 1.3
# The last two are for the native library and Netty. Without them Java logs warnings, and a later version will refuse
ENTRYPOINT ["java", \
    "-XX:MaxRAMPercentage=60", \
    "-XX:MaxDirectMemorySize=256m", \
    "-XX:+UseG1GC", \
    "-XX:+ExitOnOutOfMemoryError", \
    "-Djdk.tls.client.protocols=TLSv1.3", \
    "--enable-native-access=ALL-UNNAMED", \
    "--sun-misc-unsafe-memory-access=allow", \
    "-cp", "/opt/docker/lib/*", \
    "resourceserver.Main"]
