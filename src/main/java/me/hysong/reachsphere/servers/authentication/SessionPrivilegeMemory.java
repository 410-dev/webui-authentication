package me.hysong.reachsphere.servers.authentication;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.Getter;
import lombok.Setter;
import lombok.experimental.Accessors;

import java.util.HashMap;

public class SessionPrivilegeMemory {

    @Getter
    @Setter
    @Accessors(chain = true)
    private static class SessionPrivilege {
        private String ownerId;
        private int privilegeLevel;
        private int expireAt;

        public SessionPrivilege(String ownerId, int privilegeLevel, int expireAt) {
            this.ownerId = ownerId;
            this.privilegeLevel = privilegeLevel;
            this.expireAt = expireAt;
        }

        public boolean isPrivilegedIn(int[] privileges) {
            for (int i : privileges) {
                if (this.privilegeLevel == i) return true;
            }
            return false;
        }

        public boolean isExpired(long currentTime) {
            return currentTime > this.expireAt;
        }

        @Override
        public String toString() {
            return "SessionPrivilege(ownerId=" + ownerId + ", privilegeLevel=" + privilegeLevel + ", expireAt=" + expireAt + ")";
        }
    }


    private static final HashMap<String, SessionPrivilege> privileges = new HashMap<>();
    private static final HashMap<String, String> idToTokenLinks = new HashMap<>();
    private static final int time = 30; // 세션 만료 시간 (30분)

    public static void setSessionPrivilege(String ownerId, String sessionId, int privilege) {
        // Drop existing privilege
        String oldSessionId = idToTokenLinks.get(ownerId);
        if (oldSessionId != null) {
            SessionPrivilege sp = privileges.get(oldSessionId);
            if (sp != null) {
                sp.setExpireAt(0);
                removeSessionPrivilege(ownerId, oldSessionId);
            } else {
                idToTokenLinks.remove(ownerId);
            }
        }

        idToTokenLinks.put(ownerId, sessionId);
        privileges.put(sessionId, new SessionPrivilege(ownerId, privilege, (int)(System.currentTimeMillis() / 1000L) + (time * 60)));
    }

    public static void removeSessionPrivilege(String ownerId, String sessionId) {
        idToTokenLinks.remove(ownerId);
        privileges.remove(sessionId);
    }

    public static String getOwnerIdFromToken(String token) {
        return privileges.getOrDefault(token, new SessionPrivilege("-1", 0, 0)).getOwnerId();
    }

    public static boolean isSessionPrivileged(String ownerId, String sessionId, int ... whitelistedPrivileges) {

        if (Application.getVariable("API_USER_PRIVILEGE_CHECK_BYPASS", "false").equalsIgnoreCase("true")) {
            return true;
        }

        SessionPrivilege privilege = privileges.get(sessionId);
        if (privilege == null) {
            return false;
        }
        if (privilege.isExpired(System.currentTimeMillis() / 1000L)) {
            privileges.remove(sessionId);
            return false;
        }
        privilege.expireAt = (int)(System.currentTimeMillis() / 1000L) + (time * 60);
        return privilege.isPrivilegedIn(whitelistedPrivileges) && privilege.getOwnerId().equals(ownerId);
    }

    public static boolean isSessionPrivileged(HttpServletRequest req, int ... whitelistedPrivileges) {
        Object o = req.getSession().getAttribute("reachsphere-logon");
        if (o == null) {
            return false;
        }
        String authorizationString = o.toString();
        // Session string looks like such:
        // <username>:<id>:<email>:<token>

        // If token is in privileges map and is privileged, check and return true
        String[] parts = authorizationString.split(":");
        if (parts.length < 4) {
            return false;
        }
        String ownerId = parts[0];
        String sessionId = parts[3];
        return isSessionPrivileged(ownerId, sessionId, whitelistedPrivileges);
    }

    /**
     * 보안 페이지 접근 가능 여부 확인
     * @param req
     * @param resp
     * @param redirection 리다이렉션 URL. %redirect% 파라미터로 현재 페이지 URL이 자동으로 추가됨
     * @return
     */
    public static boolean canAccessSecurePage(HttpServletRequest req, HttpServletResponse resp, String redirection) {
        return canAccessSecurePage(req, resp, redirection, Integer.MAX_VALUE);
    }

    /**
     * 다중 권한 페이지 보안
     */
    public static boolean canAccessSecurePage(HttpServletRequest req, HttpServletResponse resp, String redirection, int ... privilegeWhitelist) {

        if (Application.getVariable("API_USER_PRIVILEGE_CHECK_BYPASS", "false").equalsIgnoreCase("true")) {
            return true;
        }

        if (!isSessionPrivileged(req, privilegeWhitelist)) {
            try {
                if (redirection == null || redirection.isEmpty()) {
                    resp.setStatus(403);
                    resp.getWriter().println("Access Denied");
                    return false;
                }
                resp.sendRedirect(redirection.replace("%redirect%", req.getRequestURI()));
            } catch (Exception e) {
                e.printStackTrace();
            }
            return false;
        }
        return true;
    }
}
