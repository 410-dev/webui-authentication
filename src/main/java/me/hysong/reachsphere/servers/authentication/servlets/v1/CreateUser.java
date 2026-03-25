package me.hysong.reachsphere.servers.authentication.servlets.v1;

import me.hysong.reachsphere.servers.authentication.AntiDDoSSys;
import me.hysong.reachsphere.servers.authentication.ApplicationLogger;
import me.hysong.reachsphere.servers.authentication.SessionPrivilegeMemory;
import me.hysong.reachsphere.servers.authentication.objects.records.human.User;
import me.hysong.reachsphere.servers.authentication.util.ParamCheck;
import me.hysong.reachsphere.servers.authentication.util.extensions.securityannotation.APICategories;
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

import static me.hysong.reachsphere.servers.authentication.util.ResponseErrorState.responseErrorState;

@WebServlet(value = "/api/v1/user/create")
public class CreateUser extends HttpServlet {

    /*

    사용자 생성 API v1

    사용자 생성시 최소 필요한 파라미터:
    1. email (string) - 사용자 이메일
    2. passwd (digested string) - 클라이언트단에서 다이제스트 된 사용자 비밀번호
    3. name (string) - 사용자 이름
    4. role (string) - 사용자 역할 (admin, staff, parents, student, tutor, homestay)
    5. authorization (string) - 만약 해당 값이 관리자의 토큰값과 일치할 경우 state 값이 자동으로 통과되도록 함 (관리자 페이지에서 생성하는 경우). 아닐 경우 빈채로 전송
                              - 틀린 값이거나 "null" 일 경우 일반 사용자가 스스로 가입하는 것으로 간주
    반환값:
    - 성공시:
        {
            "status": 0,
            "userId": "생성된 사용자 ID",
            "class": "사용자 역할",
            "subobject": {
                // 역할에 따라 추가로 생성된 하위 객체 정보 (예: Tutor, Student 객체 등)
            }
        }
    - 실패시:
        {
            "status": 1 >= n,
            "error": "오류 메시지"
        }
     */

    private ApplicationLogger logger;

    @Override
    public void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        doPost(req, resp);
    }

    @Override
    public void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {

        // DDOS 방지용 지연
        if (!AntiDDoSSys.isRequestAllowed(req, resp)) return;

        // 로그 생성
        logger = new ApplicationLogger();
        logger.info("CreateUser API called from " + req.getRemoteAddr() + " with params: " + req.getParameterMap().toString());

        // 기본 응답 헤더 설정
        resp.setContentType("application/json; charset=UTF-8");
        resp.setCharacterEncoding("UTF-8");
        JsonObject responseJson = new JsonObject();

        try {
            // 파라미터 체크
            ArrayList<String> paramsMissing = ParamCheck.checkParams(new String[]{"email", "passwd", "name", "role", "authorization"}, req);
            if (!paramsMissing.isEmpty()) {
                responseErrorState(logger, 1, "Missing parameters: " + String.join(", ", paramsMissing), resp);
                return;
            }

            // 파라미터 매핑
            String email = req.getParameter("email");
            String passwd = req.getParameter("passwd");
            String name = req.getParameter("name");
            String role = req.getParameter("role");
            String authorization = req.getParameter("authorization");

            // 사용자 존재 여부 체크
            try {
                logger.info("Checking for existing user with email: " + email);
                // 이메일로 데이터베이스 검색
                if (!new User().setEmail(email).selectBy(APICategories.AUTHENTICATION, new String[]{"email"}, 0, -1).isEmpty()) {
                    // 이미 존재하는 사용자
                    responseErrorState(logger, 2, "User with this email already exists.", resp);
                    return;
                }
            } catch (JDBCReflectionGeneralException e) {
                responseErrorState(logger, 3, "Internal code error, object reflection failed during user lookup: " + e.getMessage(), resp);
                return;
            } catch (SQLException e) {
                responseErrorState(logger, 4, "Internal error, SQL error during user lookup: " + e.getMessage(), resp);
                return;
            } catch (InitializationViolationException e) {
                responseErrorState(logger, 5, "Internal code error, database initialization failed during user lookup: " + e.getMessage(), resp);
                return;
            }

            // 하위 객체 만들기 준비
            DatabaseRecord subObject = null;
            String[] validRoles = new String[]{"admin", "staff", "parents", "homestay", "student", "tutor"};
            if (Arrays.stream(Arrays.stream(validRoles).toArray()).noneMatch(r -> r.equals(role))) {
                responseErrorState(logger, 9, "Invalid role specified \"" + role + "\", expected any of " + Arrays.stream(validRoles).toList() + ".", resp);
                return;
            }

            logger.info("No existing user found with email: " + email + ", proceeding to create new user.");

            // 사용자 생성
            User newUser = new User();
            newUser.setEmail(email);
            newUser.setPasswdDigested(passwd);
            newUser.setFullName(name);
            newUser.setRole(role);

            // 관리자 권한 확인
            int tokenPartsLocation = authorization.indexOf(":");
            if (tokenPartsLocation == -1) {
                newUser.setCurrentState("suspended");
                logger.info("Authorization token format invalid or missing, setting user state to 'suspended' for manual activation by administrator.");
            } else if (SessionPrivilegeMemory.isSessionPrivileged(authorization.substring(0, tokenPartsLocation), authorization.substring(authorization.indexOf(":") + 1))) {
                newUser.setCurrentState("normal");
                logger.info("Action committed by privileged session, directly passing user state to 'normal'.");
            } else {
                newUser.setCurrentState("suspended");
                logger.info("No privileged session detected, setting user state to 'suspended' for manual activation by administrator.");
            }
            try {
                // 사용자 데이터베이스에 삽입
                newUser.insert();
                logger.info("User (" + email + ") inserted into database, fetching created object...");

                // 성공했다는 가정 하에 Object fetch
                newUser = (User) newUser.selectBy(APICategories.AUTHENTICATION, new String[]{"email"}, 0, 1).firstEntry().getValue();
                logger.debug("New user (" + email + ") created with ID: " + newUser.getId());

            } catch (JDBCReflectionGeneralException e) {
                responseErrorState(logger, 6, "Internal code error, object reflection failed during user creation: " + e.getMessage(), resp);
                return;
            } catch (SQLException e) {
                responseErrorState(logger, 7, "Internal error, SQL error during user creation: " + e.getMessage(), resp);
                return;
            } catch (InitializationViolationException e) {
                responseErrorState(logger, 8, "Internal code error, database initialization failed during user creation: " + e.getMessage(), resp);
                return;
            } catch (Exception e) {
                e.printStackTrace();
                responseErrorState(logger, 13, "Unexpected error during user creation.: " + e.getMessage(), resp);
                return;
            }


            // 하위 객체 생성
            String searchFieldName = "email";
            switch (role) {
                //            case "admin" -> subObject = null; // 관리자 역할은 별도의 하위 객체 없음
                //            case "staff" -> subObject = null; // 스태프 역할은 별도의 하위 객체 없음
                //            case "parents" -> subObject = null; // 학부모 역할은 별도의 하위 객체 없음
                //            case "homestay" -> subObject = null; // 홈스테이 역할은 별도의 하위 객체 없음
                case "student" -> {
//                    // 학생 역할은 Student 객체 생성
//                    subObject = new Student()
//                            .setUserUplinkId(newUser.getId())
//                            .setNameKr(newUser.getFullName())
//                            .setNameEn(newUser.getFullName())
//                            .setStudentEmail(newUser.getEmail());
//                    searchFieldName = "studentEmail";
                    logger.info("Creating Student sub-object for user ID: " + newUser.getId());
                }
                case "tutor" -> {
//                    // 튜터 역할은 Tutor 객체 생성
//                    subObject = new Tutor()
//                            .setUserUplinkId(newUser.getId())
//                            .setNameKr(newUser.getFullName())
//                            .setNameEn(newUser.getFullName())
//                            .setEmail(newUser.getEmail());
//                    searchFieldName = "email";
                    logger.info("Creating Tutor sub-object for user ID: " + newUser.getId());
                }
                //            default -> {
                //                responseErrorState(logger, 9, "Invalid role specified \"" + role + "\", expected any of admin, staff, parents, student, tutor, homestay.", resp);
                //                return;
                //            }
            }

            // 하위 객체가 필요 없는 역할인 경우 성공 응답 반환
            if (subObject == null) {
                responseJson.addProperty("status", 0);
                responseJson.addProperty("userId", newUser.getId());
                responseJson.addProperty("class", role);
                resp.getWriter().println(responseJson);
                logger.info("User created (without subobject) successfully with ID: " + newUser.getId());
                return;
            }

            try {
                subObject.insert();
                logger.info("Sub-object for role '" + role + "' inserted into database for user ID: " + newUser.getId());

                // 성공했다는 가정 하에 Object fetch
                subObject = subObject.selectBy(APICategories.AUTHENTICATION, new String[]{searchFieldName}, 0, 1).firstEntry().getValue();
                logger.debug("New sub-object (" + email + ") created with PK: " + subObject.getPrimaryKeyColumnName() + "=" + subObject.getPrimaryKeyValue());

            } catch (JDBCReflectionGeneralException e) {
                responseErrorState(logger, 10, "Internal code error, object reflection failed during sub-object creation: " + e.getMessage(), resp);
                return;
            } catch (SQLException e) {
                responseErrorState(logger, 11, "Internal error, SQL error during sub-object creation: " + e.getMessage(), resp);
                return;
            } catch (InitializationViolationException e) {
                responseErrorState(logger, 12, "Internal code error, database initialization failed during sub-object creation: " + e.getMessage(), resp);
                return;
            }

            // 성공 응답
            responseJson.addProperty("status", 0);
            responseJson.addProperty("userId", newUser.getId());
            responseJson.addProperty("class", role);
            JsonObject subObjectJson = new JsonObject();
            try {
                subObjectJson.addProperty("pk", subObject.getPrimaryKeyColumnName());
                subObjectJson.addProperty(subObject.getPrimaryKeyColumnName(), subObject.getPrimaryKeyValue().toString());
            } catch (Exception e) {
                subObjectJson.addProperty("info", "Subobject created but failed to retrieve primary key info: " + e.getMessage());
            }
            responseJson.add("subobject", subObjectJson);
            resp.getWriter().println(responseJson);
            logger.info("User created successfully with ID: " + newUser.getId());
            logger.info("Response success.");

        } catch (Exception e) {
            e.printStackTrace();
            responseErrorState(logger, 99, "Unexpected server error: " + e.getMessage(), resp);
            logger.error("Unexpected server error: " + e.getMessage());
            return;
        }
    }
}
