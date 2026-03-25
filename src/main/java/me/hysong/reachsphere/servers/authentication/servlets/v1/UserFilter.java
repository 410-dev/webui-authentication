package me.hysong.reachsphere.servers.authentication.servlets.v1;

import me.hysong.reachsphere.servers.authentication.AntiDDoSSys;
import me.hysong.reachsphere.servers.authentication.ApplicationLogger;
import me.hysong.reachsphere.servers.authentication.SessionPrivilegeMemory;
import me.hysong.reachsphere.servers.authentication.objects.records.human.User;
import me.hysong.reachsphere.servers.authentication.util.ParamCheck;
import me.hysong.reachsphere.servers.authentication.util.extensions.securityannotation.APICategories;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import me.hysong.libcodablejdbc.utils.exceptions.InitializationViolationException;
import me.hysong.libcodablejdbc.utils.exceptions.JDBCReflectionGeneralException;
import me.hysong.libcodablejdbc.utils.objects.DatabaseRecord;

import java.io.IOException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;

import static me.hysong.reachsphere.servers.authentication.util.ResponseErrorState.responseErrorState;

@WebServlet(value = "/api/v1/user/filter")
public class UserFilter extends HttpServlet {

    /*

    사용자 검색 API v1

    사용자 검색시 최소 필요한 파라미터:
    1. query: 검색어 (이름, 이메일, 전화번호 등)
    2. categories: 검색 범주 (student, teacher, admin 등, 복수 선택 가능, 쉼표로 구분)
    2. limit: 반환할 최대 사용자 수 (기본값: 20)
    3. offset: 결과의 시작 위치 (기본값: 0)

    반환값:
    - JSON 배열 형태로 사용자 목록 반환
    - 각 사용자 객체는 id, name, email, phone 등의 필드 포함
     */

    private ApplicationLogger logger;

    @Override
    public void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        doPost(req, resp);
    }

    @Override
    public void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {

        // DDoS 방지용 지연
        if (!AntiDDoSSys.isRequestAllowed(req, resp)) return;

        // 로그 생성
        logger = new ApplicationLogger();
        logger.info("UserFilter API called from " + req.getRemoteAddr() + " with params: " + req.getParameterMap().toString());

        // 로그인 보안 체크
        if (!SessionPrivilegeMemory.canAccessSecurePage(req, resp, "")) return;

        // 기본 응답 헤더 설정
        resp.setContentType("application/json; charset=UTF-8");
        resp.setCharacterEncoding("UTF-8");
        JsonObject responseJson = new JsonObject();

        try {

            // 파라미터 체크
            ArrayList<String> paramsMissing = ParamCheck.checkParams(new String[]{"query", "categories"}, req);
            if (!paramsMissing.isEmpty()) {
                responseErrorState(logger, 1, "Missing parameters: " + String.join(", ", paramsMissing), resp);
                return;
            }

            // 파라미터 추출
            String query = req.getParameter("query");
            String categories = req.getParameter("categories");
            int limit = 40;
            int offset = 0;
            if (req.getParameter("limit") != null) {
                try {
                    limit = Integer.parseInt(req.getParameter("limit"));
                } catch (NumberFormatException e) {
                    responseErrorState(logger, 2, "Invalid limit parameter", resp);
                    return;
                }
            }
            if (req.getParameter("offset") != null) {
                try {
                    offset = Integer.parseInt(req.getParameter("offset"));
                } catch (NumberFormatException e) {
                    responseErrorState(logger, 3, "Invalid offset parameter", resp);
                    return;
                }
            }
            logger.info("Search parameters - query: " + query + ", categories: " + categories + ", limit: " + limit + ", offset: " + offset);

            // SQL 쿼리 생성
            // 모든 사람은 User 인스턴스를 가지고 있으므로 User 클래스에서 검색, 이후 카테고리별로 userUplinkId 로 필터링 (있는지 확인 필요)
            User dummyUser = new User();
            ArrayList<String> fields = dummyUser.getColumnNames(APICategories.LISTING); // LISTING 카테고리에 해당하는 필드만 반환
            StringBuilder sql = new StringBuilder("SELECT * FROM users WHERE (");
            for (String field : fields) {
                if (field.equals("role")) continue; // role 필드는 별도로 처리하므로 블랙리스트에 추가
                sql.append(field).append(" LIKE ? OR ");
            }
            sql.setLength(sql.length() - " OR ".length()); // 마지막 " OR " 제거
            sql.append(") ");
            sql.append(" AND role in (");
            String[] categoryArray = categories.split(",");
            for (String ignored : categoryArray) {
                sql.append("?,");
            }
            sql.setLength(sql.length() - 1); // 마지막 "," 제거
            sql.append(") ");
            String pkFieldName = "id";
            try {
                pkFieldName = new User().getPrimaryKeyColumnName();
            } catch (Exception e) { /* 무시 */ }
            sql.append("ORDER BY ").append(pkFieldName).append(" ASC LIMIT ? OFFSET ?;");
            ArrayList<Object> sqlParams = new ArrayList<>();
            //        for (int i = 0; i < fields.size() - blacklistedFields.length; i++) {
            //            sqlParams.add("%" + query + "%");
            //        }
            for (String field : fields) {
                if (field.equals("role")) continue;
                sqlParams.add("%" + query + "%");
            }
            for (String category : categoryArray) {
                sqlParams.add(category.trim());
            }
            sqlParams.add(limit);
            sqlParams.add(offset);

            // 로그를 위한 SQL 문을 평문으로 처리
            String logSql = sql.toString();
            for (Object param : sqlParams) {
                logSql = logSql.replaceFirst("\\?", "'" + param.toString() + "'");
            }
            logger.info("Executing SQL: " + logSql);

            // 쿼리 실행 및 결과 처리
            try {
                LinkedHashMap<Object, DatabaseRecord> results = new User().directSQL(sql.toString(), sqlParams.toArray());
                logger.info("Found " + results.size() + " users matching the criteria.");
                responseJson.addProperty("status", 0);
                JsonObject resultJson = new JsonObject();
                List<String> categoryList = Arrays.asList(categoryArray);
//                if (categoryList.contains("student")) {
//                    JsonArray usersArray = new JsonArray();
//                    for (DatabaseRecord record : results.values()) {
//                        User user = (User) record;
//                        logger.debug("Processing user ID: " + user.getId());
//                        LinkedHashMap<Object, DatabaseRecord> subObjectResult = new Student().setUserUplinkId(user.getId()).selectBy(APICategories.LISTING, "userUplinkId");
//                        if (subObjectResult.isEmpty()) {
//                            logger.debug("No Student record found for user ID: " + user.getId());
//                            continue;
//                        } else {
//                            logger.debug("Found Student record for user ID: " + user.getId());
//                        }
//                        JsonObject userJson = new JsonObject();
//                        userJson.addProperty("id", user.getId());
//                        userJson.addProperty("role", user.getRole());
//                        userJson.add("user", user.toJson());
//                        userJson.add("subobject", ((Student) subObjectResult.firstEntry().getValue()).toJson());
//                        usersArray.add(userJson);
//                    }
//                    resultJson.add("students", usersArray);
//                }
//                if (categoryList.contains("tutor")) {
//                    JsonArray tutorArray = new JsonArray();
//                    for (DatabaseRecord record : results.values()) {
//                        User user = (User) record;
//                        logger.debug("Processing user ID: " + user.getId());
//                        LinkedHashMap<Object, DatabaseRecord> subObjectResult = new Tutor().setUserUplinkId(user.getId()).selectBy(APICategories.LISTING, "userUplinkId");
//                        if (subObjectResult.isEmpty()) {
//                            logger.debug("No Tutor record found for user ID: " + user.getId());
//                            continue;
//                        } else {
//                            logger.debug("Found Tutor record for user ID: " + user.getId());
//                        }
//                        JsonObject userJson = new JsonObject();
//                        userJson.addProperty("id", user.getId());
//                        userJson.addProperty("role", user.getRole());
//                        userJson.add("user", user.toJson());
//                        userJson.add("subobject", ((Tutor) subObjectResult.firstEntry().getValue()).toJson());
//                        tutorArray.add(userJson);
//                    }
//                    resultJson.add("tutors", tutorArray);
//                }
//                // 기타 카테고리 처리
//                switch (categories) {
//                    case "student", "tutor" -> {
//                        // 이미 처리됨
//                    }
//                    default -> {
//                        JsonArray usersArray = new JsonArray();
//                        for (DatabaseRecord record : results.values()) {
//                            User user = (User) record;
//                            JsonObject userJson = new JsonObject();
//                            userJson.addProperty("id", user.getId());
//                            userJson.addProperty("role", user.getRole());
//                            userJson.add("user", user.toJson());
//                            usersArray.add(userJson);
//                        }
//                        resultJson.add("others", usersArray);
//                    }
//                }
                responseJson.add("results", resultJson);
            } catch (JDBCReflectionGeneralException e) {
                responseErrorState(logger, 4, "Database reflection error: " + e.getMessage(), resp);
                return;
            } catch (SQLException e) {
                responseErrorState(logger, 5, "SQL error: " + e.getMessage(), resp);
                return;
            } catch (InitializationViolationException e) {
                responseErrorState(logger, 6, "Initialization error: " + e.getMessage(), resp);
                return;
            } catch (Exception e) {
                e.printStackTrace();
                responseErrorState(logger, 7, "Unidentified general error: " + e.getMessage(), resp);
                return;
            }

            resp.getWriter().write(responseJson.toString());
        } catch (Exception e) {
            e.printStackTrace();
            responseErrorState(logger, 99, "Internal server error: " + e.getMessage(), resp);
            return;
        }
    }
}
