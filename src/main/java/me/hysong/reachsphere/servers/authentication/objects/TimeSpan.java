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
// 특정 기간을 표기하기 위한 클래스
public class TimeSpan extends CompositionObject {
    private int tzOffset;
    private long start;
    private long end;

    public TimeSpan(int tzOffset, long start, long end) {
        this.tzOffset = tzOffset;
        this.start = start;
        this.end = end;
    }

    @Override
    public LinkedHashMap<String, Object> decompose() {
        LinkedHashMap<String, Object> map = new LinkedHashMap<>();
        map.put(getPrefix() + "_tzOffset", tzOffset);
        map.put(getPrefix() + "_start", start);
        map.put(getPrefix() + "_end", end);
        return map;
    }

    @Override
    public void compose(LinkedHashMap<String, Object> fromMap) {
        this.tzOffset = (int) fromMap.get(getPrefix() + "_tzOffset");
        this.start = (long) fromMap.get(getPrefix() + "_start");
        this.end = (long) fromMap.get(getPrefix() + "_end");
    }

    @Override
    public String[] compositionKeys() {
        return new String[] { "tzOffset", "start", "end" };
    }
}
