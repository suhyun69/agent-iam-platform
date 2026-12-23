package io.agentiam.test;

import java.sql.Connection;
import java.sql.SQLException;
import javax.sql.DataSource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;

/** DB 장애를 일으킨다. 반환값을 닫으면 되돌린다. 같은 DB를 쓰는 테스트와 동시에 돌리지 않는다. */
public final class DbFaults {

    /** 열려 있는 동안 장애가 계속된다. */
    public interface Fault extends AutoCloseable {

        @Override
        void close();
    }

    private DbFaults() {
    }

    /** 이 테이블의 INSERT가 오류를 낸다. */
    public static Fault failInserts(DataSource dataSource, String table) {
        return onInsert(dataSource, table, "RAISE EXCEPTION 'test fault'");
    }

    /** 이 테이블에 INSERT하는 순간 DB 연결이 끊긴다. 앱이 그 자리에서 죽은 것과 같은 상태를 DB에 남긴다. */
    public static Fault crashOnInsert(DataSource dataSource, String table) {
        return onInsert(dataSource, table, "PERFORM pg_terminate_backend(pg_backend_pid())");
    }

    /** {@code SELECT ... FOR UPDATE}로 고른 행을 다른 트랜잭션이 잡고 있게 한다. */
    public static Fault lockRows(DataSource dataSource, String selectForUpdate, Object... args) {
        try {
            var connection = dataSource.getConnection();
            try {
                connection.setAutoCommit(false);
                var rows = new JdbcTemplate(new SingleConnectionDataSource(connection, true))
                        .queryForList(selectForUpdate, args);
                if (rows.isEmpty()) {
                    throw new IllegalArgumentException("잠글 행이 없다");
                }
            } catch (SQLException | RuntimeException e) {
                release(connection);
                throw e;
            }
            return () -> release(connection);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void release(Connection connection) {
        try (connection) {
            connection.rollback();
            connection.setAutoCommit(true);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Fault onInsert(DataSource dataSource, String table, String statement) {
        if (!table.matches("[a-z_]+")) {
            throw new IllegalArgumentException(table);
        }
        var jdbc = new JdbcTemplate(dataSource);
        jdbc.execute("CREATE FUNCTION test_fault_" + table + "() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
                + statement + "; RETURN NEW; END $$");
        jdbc.execute("CREATE TRIGGER test_fault BEFORE INSERT ON " + table
                + " FOR EACH ROW EXECUTE FUNCTION test_fault_" + table + "()");
        return () -> jdbc.execute("DROP FUNCTION test_fault_" + table + "() CASCADE");
    }
}
