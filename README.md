# ReachSphere Authentication WebUI


## Tech Stacks
- Java 25
- Gradle (Kotlin DSL)

## 의존성 라이브러리
- libcodablejdbc (Proprietary)
- libcodablejson (Proprietary)
- Gson
- MariaDB Connector/J
- Project Lombok
- Jetty
- Reflections
- HikariCP
- Jakarta Servlet API
- SLF4J

## 빌드
```bash
./gradlew build
```

## 실행
```bash
java -jar webui-authentication.local.app.jar
```

## 실행 매개변수 (선택 사항)
`--build-tables`: 데이터베이스 테이블을 생성 후 종료합니다. 다른 매개변수는 무시됩니다.\
`--apis`: 매핑할 API 버전을 선택합니다. 복수 선택이 가능합니다. (예: `--apis=v1,v2`)\
`--port`: 서버가 바인딩될 포트 번호를 지정합니다. 기본값은 8080입니다. (예: `--port=9090`)\
`--ddospolicy`: DDoS 방어 정책 값을 지정합니다. 사용 방법은 아래 DDOS 방어 정책을 참고하세요. (예: `--ddospolicy=<policy string>`)\
`--variables`: 추가 환경변수를 지정합니다. 사용 방법은 아래 추가 환경변수를 참고하세요. (예: `--variables=<.env file path>`)

## 필수 환경변수
`MARIADB_HOST`: MariaDB 호스트 주소\
`MARIADB_PORT`: MariaDB 포트 번호\
`MARIADB_USER`: MariaDB 접속 사용자 이름\
`MARIADB_PASSWORD`: MariaDB 접속 비밀번호\
`MARIADB_MAX_POOL`: MariaDB 최대 커넥션 풀 크기


## DDOS 정책 문자열
DDOS 방어 정책 문자열은 다음과 같은 형식으로 구성됩니다:

```
<정책이름>=<값>;<정책이름>=<값>;...
```

제공되는 DDOS 방어 기능 목록은 다음과 같습니다:
- `RateLimit.Enabled`: 요청 속도 제한 기능 활성화 여부 (true/false)
  - 요청 속도 제한이 활성화되면, 클라이언트는 지정된 시간 창 내에 허용된 최대 요청 수를 초과할 수 없습니다.
  - 기본 값은 True 입니다.
- `RateLimit.TimeWindow`: 시간 창 크기 (밀리초 단위)
  - 속도 제한을 탐지하기 위해 검사할 요청 횟수의 가장 오래된 시간을 설정합니다.
  - 기본값은 60000 밀리초 (1분) 입니다.
- `RateLimit.MaxRequests`: 시간 창 내 최대 허용 요청 수
  - 시간 창 내에 허용되는 최대 요청 수를 지정합니다. 만약 `RateLimit.TimeWindow` 값이 60000 밀리초이고, `RateLimit.MaxRequests` 값이 100이라면, 클라이언트는 1분에 최대 100개의 요청을 보낼 수 있습니다.
  - 기본값은 100 입니다.
- `RateLimit.GenerousMode.Enabled`: 관대한 모드 활성화 여부 (true/false)
  - 관대한 모드는 클라이언트가 속도 제한을 초과했을때 거절 대신 대기 후 요청을 처리하도록 허용합니다.
  - 기본 값은 False 입니다.
- `RateLimit.GenerousMode.WaitDuration`: 관대한 모드 대기 시간 (밀리초 단위)
  - 거절 대신 대기할 시간을 지정합니다.
  - 기본값은 0 밀리초 입니다.
  - 값이 0일경우, 관대한 모드 대기 시간은 자동으로 `RateLimit.TimeWindow / RateLimit.MaxRequests * 2` 값으로 설정됩니다.
- `IntentionalLatency.Enabled`: 의도적 지연 기능 활성화 여부 (true/false)
  - 의도적 지연 기능이 활성화되면, 서버는 DDOS 방어 기능이 활성화 된 API 엔드포인트에서 각 요청에 대해 지정된 지연 시간을 추가합니다.
  - 기본 값은 False 입니다.
- `IntentionalLatency.Duration`: 의도적 지연 시간 (밀리초 단위)
  - 각 요청에 대해 추가할 지연 시간을 지정합니다.
  - 기본값은 300 밀리초 입니다.
- `DenialCodeOnBlock`: 차단 시 반환할 HTTP 상태 코드
  - 클라이언트가 DDOS 방어 정책에 의해 차단될 때 반환할 HTTP 상태 코드를 지정합니다.
  - 기본값은 429 입니다.
- `DenialMessageOnBlock`: 차단 시 반환할 메시지
  - 클라이언트가 DDOS 방어 정책에 의해 차단될 때 반환할 메시지를 지정합니다.
  - 기본값은 "Too Many Requests" 입니다.

## WAR 파일
- webui-authentication.local.war: Apache Tomcat 호환 CRM 백엔드 API 서비스
