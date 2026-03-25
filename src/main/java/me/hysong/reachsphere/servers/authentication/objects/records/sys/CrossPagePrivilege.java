package me.hysong.reachsphere.servers.authentication.objects.records.sys;

import me.hysong.reachsphere.servers.authentication.util.extensions.securityannotation.APICategories;
import me.hysong.reachsphere.servers.authentication.util.objects.MariaDB;
import lombok.Getter;
import me.hysong.libcodablejdbc.*;
import me.hysong.libcodablejdbc.Record;
import me.hysong.libcodablejdbc.utils.objects.DatabaseRecord;
import me.hysong.libcodablejdbc.utils.objects.SearchExpression;
import me.hysong.libcodablejson.Encodable;
import me.hysong.libcodablejson.JsonCodable;

import java.util.LinkedHashMap;

@Getter
@Encodable
@Record
@Database(db = "reachsphere_auth", table = "cross_page_privileges")
@PrimaryKey(column = "id")
public class CrossPagePrivilege extends DatabaseRecord implements JsonCodable {

    @Automatic private int id;
    private String roleName;
    private int privilegeNum;

    public CrossPagePrivilege() {
        super(new MariaDB());
    }

    public void setPrivilegeNum(int newNum) {
        setPrivilegeNum(newNum, false);
    }

    public void setPrivilegeNum(int newNum, boolean noSearch) throws RuntimeException {
        if (!noSearch) {
            try {
                SearchExpression exp = new SearchExpression()
                        .column("privilegeNum")
                        .isEqualTo(newNum);
                LinkedHashMap<Object, DatabaseRecord> result = new CrossPagePrivilege().getController().searchBy(APICategories.AUTHENTICATION, this, 0, -1, new SearchExpression[]{exp});
                if (result != null && !result.isEmpty()) {
                    throw new IllegalArgumentException("Privilege number " + newNum + " is already assigned in database.");
                }
            } catch (Exception e) {
                throw new RuntimeException("SQL Query error while looking up for duplicated privilege: " + e.getMessage(), e);
            }
        }
        privilegeNum = newNum;
    }

    public void setRoleName(String name) {
        setRoleName(name, false);
    }

    public void setRoleName(String newName, boolean noSearch) throws RuntimeException {
        if (!noSearch) {
            try {
                SearchExpression exp = new SearchExpression()
                        .column("roleName")
                        .isEqualTo(newName);
                LinkedHashMap<Object, DatabaseRecord> result = new CrossPagePrivilege().getController().searchBy(APICategories.AUTHENTICATION, this, 0, -1, new SearchExpression[]{exp});
                if (result != null && !result.isEmpty()) {
                    throw new IllegalArgumentException("Role name " + newName + " is already assigned in database.");
                }
            } catch (Exception e) {
                throw new RuntimeException("SQL Query error while looking up for duplicated role name in privilege table: " + e.getMessage(), e);
            }
        }
        roleName = newName;
    }

}
