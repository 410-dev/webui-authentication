package me.hysong.reachsphere.servers.authentication.util.extensions.securityannotation;

//public enum APICategories {
//
//    AUTHENTICATION(256),
//    LISTING(0),
//    CREATION(64),
//    UPDATE(128),
//    DELETION(192);
//
//    public final int privilegeLevel;
//
//    APICategories(int privilegeLevel) {
//        this.privilegeLevel = privilegeLevel;
//    }
//}


public class APICategories {
    public static final int AUTHENTICATION = 256;
    public static final int LISTING = 0;
    public static final int CREATION = 64;
    public static final int UPDATE = 128;
    public static final int DELETION = 192;
}