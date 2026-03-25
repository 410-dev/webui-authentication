package me.hysong.reachsphere.servers.authentication.servlets.v1;

import me.hysong.reachsphere.servers.authentication.ApplicationLogger;
import me.hysong.reachsphere.servers.authentication.SessionPrivilegeMemory;
import me.hysong.reachsphere.servers.authentication.objects.records.human.User;
import me.hysong.reachsphere.servers.authentication.util.ResponseErrorState;
import me.hysong.reachsphere.servers.authentication.util.extensions.securityannotation.APICategories;
import com.google.gson.JsonObject;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import me.hysong.libcodablejdbc.utils.objects.DatabaseRecord;
import me.hysong.libcodablejdbc.utils.objects.SearchExpression;

import java.io.IOException;
import java.util.LinkedHashMap;

@WebServlet(value = "/api/v1/user/login")
public class Login extends HttpServlet {

    /*

    로그인 API v1

    로그인 시 두가지 방법을 활용할 수 있음:
    1. 이미 발행된 토큰과 이메일을 대조하기
       -> 로그인이 이미 되어있는 장치에 한해 사용. 매번 로그인 확인시마다 토큰의 유효 기간이 초기화 된다 // TODO 이 부분 보안에 대해 검토 필요
    2. 이메일과 비밀번호를 대조하기


    1번 방법 사용시 파라미터:
    1. type (int) - 1로 고정
    2. email (string) - 사용자 이메일
    3. token (string) - 이전에 발행된 토큰

    2번 방법 사용시 파라미터:
    1. type (int) - 2로 고정
    2. email (string) - 사용자 이메일
    3. passwd (digested string) - 클라이언트단에서 다이제스트 된 사용자 비밀번호

    반환값:
    - 성공시:
        {
            "status": 0,
            "token": "새로 발행된 토큰 문자열",
            "user": {
                // 사용자 정보 (이메일, 이름 등)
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

        // 로그 출력용 로거 초기화
        logger = new ApplicationLogger();
        logger.info("Login API v1 called from " + req.getRemoteAddr());

        // 기본 반환 준비
        resp.setContentType("application/json");
        resp.setCharacterEncoding("UTF-8");
        JsonObject responseJson = new JsonObject();

        try {
            // 로그인 로직
            String typeParam = req.getParameter("type");
            if (typeParam == null) {
                responseJson.addProperty("status", 1);
                responseJson.addProperty("error", "Missing 'type' parameter.");
                resp.getWriter().write(responseJson.toString());
                return;
            }

            // type 파라미터에 따른 처리
            int type;
            try {
                type = Integer.parseInt(typeParam);
            } catch (NumberFormatException e) {
                responseJson.addProperty("status", 2);
                responseJson.addProperty("error", "Invalid 'type' parameter.");
                resp.getWriter().write(responseJson.toString());
                return;
            }

            switch (type) {
                case 1: {
                    // 토큰 인증 방식
                    logger.debug("Authenticating using token...");
                    String email = req.getParameter("email");
                    String token = req.getParameter("token");
                    if (email == null || token == null) {
                        ResponseErrorState.responseErrorState(logger, 3, "Missing 'email' or 'token' parameter.", resp);
                        return;
                    }

                    // SessionMemory 에서 가져오기
                    String ownerIdStr = SessionPrivilegeMemory.getOwnerIdFromToken(token);
                    User user = null;
                    if (ownerIdStr.equalsIgnoreCase("-1")) {
                        ResponseErrorState.responseErrorState(logger, 9, "Invalid email or token.", resp);
                        return;
                    }
                    try {
                        LinkedHashMap<Object, DatabaseRecord> result = new User().getController().searchBy(APICategories.AUTHENTICATION, new User(), 0, -1, new SearchExpression[]{new SearchExpression().column("id").isEqualTo(ownerIdStr)});
                        if (result == null) {
                            ResponseErrorState.responseErrorState(logger, 10, "Invalid email or token.", resp);
                            return;
                        } else if (result.isEmpty()) {
                            ResponseErrorState.responseErrorState(logger, 11, "Invalid email or token.", resp);
                            return;
                        } else {
                            user = (User) result.firstEntry().getValue();
                        }
                    } catch (Exception e) {
                        e.printStackTrace();
                        ResponseErrorState.responseErrorState(logger, 8, "Token seems to be failed", resp);
                        return;
                    }


                    if (user == null) {
                        ResponseErrorState.responseErrorState(logger, 4, "Invalid email or token.", resp);
                        return;
                    }
                    String newToken = user.makeToken();
                    SessionPrivilegeMemory.setSessionPrivilege(String.valueOf(user.getId()), newToken, user.getPrivilegeInt());
                    responseJson.addProperty("status", 0);
                    responseJson.addProperty("token", newToken);
                    responseJson.add("user", user.toJson());
                    resp.getWriter().println(responseJson);
                    break;
                }
                case 2: {
                    // 비밀번호 인증 방식
                    logger.debug("Authenticating using password...");
                    String email = req.getParameter("email");
                    String passwd = req.getParameter("passwd");
                    if (email == null || passwd == null) {
                        ResponseErrorState.responseErrorState(logger, 5, "Missing 'email' or 'passwd' parameter.", resp);
                        return;
                    }

                    User user = authenticateWithPasswd(email, passwd);
                    if (user == null) {
                        ResponseErrorState.responseErrorState(logger, 6, "Invalid email or password.", resp);
                        return;
                    }
                    String newToken = user.makeToken();
                    SessionPrivilegeMemory.setSessionPrivilege(String.valueOf(user.getId()), newToken, user.getPrivilegeInt());
                    responseJson.addProperty("status", 0);
                    responseJson.addProperty("token", newToken);
                    responseJson.add("user", user.toJson());
                    resp.getWriter().println(responseJson);
                    break;
                }
                default: {
                    ResponseErrorState.responseErrorState(logger, 7, "Unsupported 'type' parameter: " + type, resp);
                    return;
                }
            }
        } catch (Exception e) {
            e.printStackTrace();
            ResponseErrorState.responseErrorState(logger, 99, "Internal server error: " + e.getMessage(), resp);
            return;
        }
    }

    private User authenticateWithPasswd(String email, String digestedpasswd) {
        try {
            LinkedHashMap<Object, DatabaseRecord> queryMap = new User().setEmail(email).selectBy(APICategories.AUTHENTICATION, "email");
            logger.info("Login attempt for email: " + email);
            logger.debug("Number of users found: " + queryMap.size());
            for (Object key : queryMap.keySet()) {
                User user = (User) queryMap.get(key);
                logger.debug("Digested password: " + digestedpasswd);
                logger.debug("Stored password:   " + user.getPasswdDigested());
                if (user.isPasswordCorrect(digestedpasswd)) {
                    logger.debug("User authenticated successfully: " + email);
                    return user;
                }
            }
            logger.info("Authentication failed for email: " + email);
        } catch (Exception e) {
            e.printStackTrace();
        }
        return null;
    }

}