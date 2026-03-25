package me.hysong.reachsphere.servers.authentication.objects;

import lombok.Getter;
import lombok.Setter;
import me.hysong.libcodablejdbc.CompositionObject;
import me.hysong.libcodablejson.Codable;
import me.hysong.libcodablejson.JsonCodable;
import java.io.Serializable;
import java.text.DecimalFormat;
import java.util.HashMap;
import java.util.LinkedHashMap;

@Codable
@Getter
@Setter
public class ExamState extends CompositionObject {

    private String examType; // Any of "IELTS" or "OSSLT"
    private double scoreOverall;
    private HashMap<String, Double> scoreCategory;
    private String status;
    private String notes;

    public ExamState(String examType, double scoreOverall, HashMap<String, Double> scoreCategory, String status, String notes) {
        this.examType = examType;
        this.scoreOverall = scoreOverall;
        this.scoreCategory = scoreCategory;
        this.status = status;
        this.notes = notes;
    }

    public void setScore(double score) {
        // 부동소수점 오류 제거
        this.scoreOverall = Double.parseDouble(new DecimalFormat("#.##").format(score));
    }

    @Override
    public LinkedHashMap<String, Object> decompose() {
        LinkedHashMap<String, Object> map = new LinkedHashMap<>();
        map.put(getPrefix() + "_examType", examType);
        map.put(getPrefix() + "_scoreOverall", scoreOverall);
        if (scoreCategory != null) {
            for (String key : scoreCategory.keySet()) {
                map.put(getPrefix() + "_" + key, scoreCategory.get(key));
            }
        }
        map.put(getPrefix() + "_status", status);
        map.put(getPrefix() + "_notes", notes);
        return map;
    }

    @Override
    public void compose(LinkedHashMap<String, Object> fromMap) {
        this.examType = (String) fromMap.get(getPrefix() + "_examType");
        this.scoreOverall = (double) fromMap.get(getPrefix() + "_scoreOverall");
        this.status = (String) fromMap.get(getPrefix() + "_status");
        this.notes = (String) fromMap.get(getPrefix() + "_notes");
        // scoreCategory는 별도로 처리 필요
    }

    @Override
    public String[] compositionKeys() {
        return new String[] {
            "examType",
            "scoreOverall",
            "status",
            "notes"
        };
    }
}
