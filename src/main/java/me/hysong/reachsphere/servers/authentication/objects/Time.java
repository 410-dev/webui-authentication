package me.hysong.reachsphere.servers.authentication.objects;

import lombok.Getter;
import lombok.Setter;
import me.hysong.libcodablejdbc.CompositionObject;
import me.hysong.libcodablejson.Codable;
import me.hysong.libcodablejson.JsonCodable;

import java.util.HashMap;
import java.util.LinkedHashMap;

@Getter
@Setter
@Codable
// 특정 시간을 표기하기 위한 클래스
public class Time extends CompositionObject {
    private int tzOffset;
    private long time;

    public Time(int tzOffset, long time) {
        this.tzOffset = tzOffset;
        this.time = time;
    }

    @Override
    public LinkedHashMap<String, Object> decompose() {
        LinkedHashMap<String, Object> map = new LinkedHashMap<>();
        map.put(getPrefix() + "_tzOffset", tzOffset);
        map.put(getPrefix() + "_time", time);
        return map;
    }

    @Override
    public void compose(LinkedHashMap<String, Object> fromMap) {
        this.tzOffset = (int) fromMap.get(getPrefix() + "_tzOffset");
        this.time = (long) fromMap.get(getPrefix() + "_time");
    }

    @Override
    public String[] compositionKeys() {
        return new String[] { "tzOffset", "time" };
    }
}
