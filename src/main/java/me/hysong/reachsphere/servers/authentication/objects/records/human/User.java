package me.hysong.reachsphere.servers.authentication.objects.records.human;

import me.hysong.reachsphere.servers.authentication.objects.Time;
import me.hysong.reachsphere.servers.authentication.objects.records.sys.CrossPagePrivilege;
import me.hysong.reachsphere.servers.authentication.util.SHAEncoder;
import me.hysong.reachsphere.servers.authentication.util.extensions.securityannotation.APICategories;
import me.hysong.reachsphere.servers.authentication.util.objects.MariaDB;
import lombok.Getter;
import lombok.Setter;
import lombok.experimental.Accessors;
import me.hysong.libcodablejdbc.*;
import me.hysong.libcodablejdbc.Record;
import me.hysong.libcodablejdbc.utils.objects.DatabaseRecord;
import me.hysong.libcodablejson.Encodable;
import me.hysong.libcodablejson.JsonCodable;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Random;

import static me.hysong.reachsphere.servers.authentication.util.extensions.securityannotation.APICategories.AUTHENTICATION;

@Getter
@Record
@Database(db = "reachsphere_auth", table = "users")
@PrimaryKey(column="id")
/*
  로그온 가능한 사용자의 정보를 담고 있는 데이터베이스 레코드.
 */
@Accessors(chain = true)
public class User extends DatabaseRecord implements JsonCodable {

    // 로그인 정보 및 권한
    @Encodable @Automatic private int id;          // Auto Increment 항목. "INSERT" 쿼리시 내용이 반영되지 않음.
    @Encodable @Setter private String email; // PK
    @Column(minAccessLevel = AUTHENTICATION) private String passwdDigested;
    @Encodable @Setter private String role; // 다음중 하나: admin, staff, parents, student, tutor, homestay

    // 표시 정보
    @Encodable @Setter private String fullName;

    // 보안 관련 정보
    @NotColumn public static final int LOGIN_MAX_TRIALS = 5;
    @Encodable private int loginTrials;                // 로그인 성공시 0으로 초기화, 실패시 1 증가.
    @Encodable @Getter private boolean logonEnabled;
    @Encodable @Setter private String currentState;    // 계정 상태: normal: 정상, banned: 보안오류로 차단, suspended: 비활성화, quit: 그만둠
    @Encodable private Time lastLogon;                 // 관련 법률에 따라 계정이 일정 기간동안 로그인 하지 않으면 휴면 상태 (suspend) 로 빠짐
    @Encodable private boolean isTemporaryPassword;    // 임시 비번일 경우 강제로 비번 번경 페이지로 돌림
    @Encodable private ArrayList<Integer> logonRecord; // 로그온 기록 (LogonTrialRecord 클래스) 데이터베이스의 ID 목록
    @Encodable private Time twoFactorExpiry;           // 2단계 인증 키 만료 시점
    @Column(minAccessLevel = AUTHENTICATION) private String twoFactorKey;            // 2단계 인증 키

    public User() {
        super(new MariaDB());
    }

    /**
     * 비밀번호의 복잡도가 요구 사항에 알맞는지 확인하는 메서드
     * 1. 12자리 이상, 150자리 이하
     * 2. 알파벳 대문자 포함
     * 3. 알파벳 소문자 포함
     * 4. 숫자 1자리 이상 포함
     * 5. 특수문자 1자리 이상 포함
     * @param plainText 평문 비밀번호
     * @return 요구사항에 맞지 않는 조건 번호를 포함 (예: 2, 4 가 들어있다면, 비밀번호는 알파벳 대문자를 포함하지 않고 숫자를 포함하지 않았음을 나타냄)
     */
    public static ArrayList<Integer> passwordMatchesComplexityCriteria(String plainText) {
        ArrayList<Integer> failedCriteria = new ArrayList<>();

        // 모든 조건 불만족
        if (plainText == null) {
            for (int i = 1; i <= 5; i++) {
                failedCriteria.add(i);
            }
            return failedCriteria;
        }

        // 1. 길이 확인
        if (plainText.length() < 12 || plainText.length() > 150) {
            failedCriteria.add(1);
        }

        // 2. 대문자 포함 여부
        if (!plainText.matches(".*[A-Z].*")) {
            failedCriteria.add(2);
        }

        // 3. 소문자 포함 여부
        if (!plainText.matches(".*[a-z].*")) {
            failedCriteria.add(3);
        }

        // 4. 숫자 포함 여부
        if (!plainText.matches(".*[0-9].*")) {
            failedCriteria.add(4);
        }

        // 5. 특수문자 포함 여부 (알파벳/숫자 제외 모든 문자)
        if (!plainText.matches(".*[^a-zA-Z0-9].*")) {
            failedCriteria.add(5);
        }

        return failedCriteria;
    }

    /**
     * 비밀번호를 복호화 불가능한 SHA-256으로 변환
     * @param plainTextPassword 평문 비밀번호
     * @return SHA-256 다이제스트 값
     */
    private String passwordDigest(String plainTextPassword) {
        if (plainTextPassword == null) {
            return null;
        }
        for (int i = 0; i < 3; i++) {
            plainTextPassword = SHAEncoder.hash256(plainTextPassword);
        }
        return plainTextPassword;
    }

    /**
     * 비밀번호 설정시 Digest 를 적용하기 위한 전용 Setter 메서드
     * @param plainTextPassword 평문 비밀번호
     */
    public void setPasswdDigested(String plainTextPassword) {
        this.passwdDigested = passwordDigest(plainTextPassword);
    }

    /**
     * 비밀번호가 올바른지 대조함.
     * @param plainTextPassword 평문 비밀번호
     * @return 비밀번호의 일치 여부
     */
    public boolean isPasswordCorrect(String plainTextPassword) {
        return passwordDigest(plainTextPassword).equals(getPasswdDigested());
    }

    /**
     * 인증 토큰 생성
     * @return 새로 생성된 토큰
     */
    public String makeToken() {
        final String CHAR_POOL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        int length = 64;
        StringBuilder sb = new StringBuilder(length);
        Random random = new Random();
        for (int i = 0; i < length; i++) {
            int randomIndex = random.nextInt(CHAR_POOL.length());
            sb.append(CHAR_POOL.charAt(randomIndex));
        }
        return sb.toString();
    }

    /**
     * 권한 숫자를 반환한다. CrossPagePrivilege 에서 불러오기를 시도하지만 실패할 경우 다음과 같은 폴백을 사용한다.
     *   admin: Integer.MAX
     *   staff: Integer.MAX - 1
     *   tutor: 20
     *   parents: 10
     *   homestay: 5
     *   student: 1
     * @return 권한 숫자
     */
    public int getPrivilegeInt() {
        return getPrivilegeIntForRole(role);
    }


    public static int getPrivilegeIntForRole(String role) {
        CrossPagePrivilege cp = new CrossPagePrivilege();
        cp.setRoleName(role, true);
        try {
            LinkedHashMap<Object, DatabaseRecord> cpResults = cp.selectBy(APICategories.LISTING, "roleName");
            // Return the very first one that is returned from d
            if (cpResults == null) throw new RuntimeException("Failed to fetch CrossPagePrivilege from database.");
            if (cpResults.isEmpty()) return 0; // TODO 만약 권한이 하나도 설정되어있지 않다면?? -> TableBuild 시에 preset 으로 추가하는게 어떨지?
            CrossPagePrivilege ncp = (CrossPagePrivilege) cpResults.firstEntry().getValue();
            return ncp.getPrivilegeNum();
        } catch (Exception e) {
            e.printStackTrace();
            System.out.println("ERROR: Failed iterating through CrossPagePrivilege. Using fallback.");
            return switch (role) {
                case "admin" -> Integer.MAX_VALUE;
                case "staff" -> Integer.MAX_VALUE - 1;
                case "tutor" -> 20;
                case "parents" -> 10;
                case "homestay" -> 5;
                case "student" -> 1;
                default -> 0;
            };
        }
    }
}
