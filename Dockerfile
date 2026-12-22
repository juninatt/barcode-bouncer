# syntax=docker/dockerfile:1

# Build stage: compile the application and create a minimal Java runtime for it.
FROM eclipse-temurin:25-jdk@sha256:a3004be8af9de358fb952d3535a3c3475d16d32430b9dff29f91a6fb8f9c8677 AS build

# The Maven wrapper needs unzip: without it, it fetches a differently packaged
# distribution and its checksum check fails. Only the build stage gets it.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends unzip \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY .mvn/ .mvn/
COPY mvnw pom.xml ./
COPY src/ src/
RUN --mount=type=cache,target=/root/.m2 \
    sh mvnw --batch-mode --no-transfer-progress package -DskipTests \
    && mkdir -p /app \
    && cp target/barcode-bouncer-*.jar /app/barcode-bouncer.jar \
    && cp -r target/lib /app/lib

# Only the modules the application needs; java.desktop provides image decoding.
RUN jlink --add-modules java.base,java.desktop \
    --strip-debug --no-man-pages --no-header-files --compress=zip-6 \
    --output /opt/jre

# Runtime stage: no shell, no package manager, non-root user.
FROM gcr.io/distroless/base-debian13:nonroot@sha256:90ec1ffea069bc956aefca8e868eaf22db7126950e25fc63913c07a5c518ec75

COPY --from=build /opt/jre /opt/jre
COPY --from=build /app /app

USER nonroot
WORKDIR /work

ENTRYPOINT ["/opt/jre/bin/java", \
    "-Djava.awt.headless=true", \
    "-XX:-UsePerfData", \
    "-XX:MaxRAMPercentage=75", \
    "-jar", "/app/barcode-bouncer.jar"]
