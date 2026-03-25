package me.hysong.reachsphere.servers.authentication.objects.records;

import me.hysong.reachsphere.servers.authentication.objects.Time;
import me.hysong.reachsphere.servers.authentication.util.objects.MariaDB;
import lombok.Getter;
import lombok.Setter;
import me.hysong.libcodablejdbc.Automatic;
import me.hysong.libcodablejdbc.Database;
import me.hysong.libcodablejdbc.PrimaryKey;
import me.hysong.libcodablejdbc.Record;
import me.hysong.libcodablejdbc.utils.objects.DatabaseRecord;

@Getter
@Setter
@Record
@Database(db = "reachsphere_auth", table = "logon_trial_records")
@PrimaryKey(column="id")
/*
  로그온 시도를 기록하는 데이터베이스 레코드 기록.
 */
public class LogonTrialRecord extends DatabaseRecord {

    @Automatic private int id; // Auto Increment 항목. "INSERT" 쿼리시 내용이 반영되지 않음.
    private Time time;
    private String ip;
    private String region;
    private String userUUID;

    public LogonTrialRecord(){
        super(new MariaDB());
    }

    /**
     * 로그온 시도를 기록하는 데이터베이스 레코드를 생성하는 생성자.
     * @param time 로그온 시도 시간
     * @param ip 로그온 시도 위치 (request 기반 IP 주소)
     * @param region GeoIP 기반 지역 명칭
     * @param userUUID 사용자에 바인딩 하는 UUID
     */
    public LogonTrialRecord(Time time, String ip, String region, String userUUID) {
        super(new MariaDB());
        this.time = time;
        this.ip = ip;
        this.region = region;
        this.userUUID = userUUID;
    }
}
