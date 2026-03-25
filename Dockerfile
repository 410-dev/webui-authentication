# Build from gradle
FROM eclipse-temurin:25-jdk AS builder

WORKDIR /app

COPY . .

RUN chmod +x gradlew && ./gradlew build -x test

# Execution stage
FROM eclipse-temurin:25-jre

WORKDIR /app

COPY --from=builder /app/server.local.jar server.local.jar
COPY dbcfg.env .

EXPOSE 8000

CMD java -jar server.local.jar --variables=dbcfg.env --build-tables && \
    echo "Table build successful. Starting server..." && \
    exec java -jar server.local.jar \
    --variables=dbcfg.env \
    --apis=v1 \
    --port=8000 \
    --ddospolicy="RateLimit.Enabled=true;RateLimit.MaxRequests=400;RateLimit.GenerousMode.Enabled=true;IntentioinalLatency.Enabled=true;IntentionalLatency.Duration=200"

