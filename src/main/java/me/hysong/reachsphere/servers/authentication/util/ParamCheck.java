package me.hysong.reachsphere.servers.authentication.util;

import jakarta.servlet.http.HttpServletRequest;

import java.util.ArrayList;

public class ParamCheck {
    public static ArrayList<String> checkParams(String[] requiredParams, HttpServletRequest req) {
        ArrayList<String> missingParams = new ArrayList<>();
        for (String param : requiredParams) {
            if (req.getParameter(param) == null || req.getParameter(param).isEmpty()) {
                missingParams.add(param);
            }
        }
        return missingParams;
    }
}
