FROM maven:3.9.16-eclipse-temurin-21 AS build

WORKDIR /app

COPY pom.xml .
COPY src/ src/

RUN mvn --batch-mode --no-transfer-progress verify

FROM eclipse-temurin:21-jre-noble

WORKDIR /app

RUN curl --version
COPY --from=build /app/target/*.jar app.jar

USER 10001:10001
CMD ["java", "-jar", "app.jar"]