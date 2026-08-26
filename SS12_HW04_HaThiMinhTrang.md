## 1. Mã Nguồn Hoàn Chỉnh Lớp Java (`SafeSqlValidator.java`)

```java
package com.rikkei.mcp.security;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class SafeSqlValidator {

    // Danh sách các từ khóa SQL nguy hiểm bị cấm
    private static final String[] FORBIDDEN_KEYWORDS = {
        "DROP", "DELETE", "UPDATE", "INSERT", "ALTER", "TRUNCATE", "GRANT", "REVOKE", "EXEC"
    };

    // Pattern kiểm tra các ký tự comment SQL nguy hiểm (-- hoặc /* ... */) và dấu chấm phẩy (;)
    private static final Pattern DANGEROUS_CHARS_PATTERN = Pattern.compile("(--|/\\*|\\*/|;)");

    // Pattern tìm mệnh đề LIMIT và giá trị số phía sau (không phân biệt hoa/thường)
    private static final Pattern LIMIT_PATTERN = Pattern.compile("(?i)\\bLIMIT\\s+(\\d+)");

    /**
     * Phương thức kiểm duyệt và chuẩn hóa câu lệnh SQL trước khi thực thi
     *
     * @param rawSql Câu lệnh SQL thô nhận được từ LLM
     * @return Câu lệnh SQL đã qua kiểm duyệt và đảm bảo an toàn
     * @throws SecurityException Nếu vi phạm quy tắc an toàn
     */
    public static String validateAndSanitize(String rawSql) {
        if (rawSql == null || rawSql.trim().isEmpty()) {
            throw new SecurityException("Câu lệnh SQL không được để trống.");
        }

        String sql = rawSql.trim();

        // Quy tắc 1: Chỉ chấp nhận câu lệnh bắt đầu bằng SELECT
        if (!sql.substring(0, Math.min(sql.length(), 6)).equalsIgnoreCase("SELECT")) {
            throw new SecurityException("Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.");
        }

        // Quy tắc 2: Lọc ký tự nguy hiểm (--, /*, */, ;)
        if (DANGEROUS_CHARS_PATTERN.matcher(sql).find()) {
            throw new SecurityException("Phát hiện từ khóa SQL nguy hiểm hoặc ký tự cấm bị phát hiện trong câu lệnh.");
        }

        // Quy tắc 2: Lọc các từ khóa SQL phá hoại
        for (String keyword : FORBIDDEN_KEYWORDS) {
            // Dùng word boundary (\b) để tránh bắt nhầm từ chứa chuỗi con (ví dụ: UPDATED)
            Pattern pattern = Pattern.compile("(?i)\\b" + keyword + "\\b");
            if (pattern.matcher(sql).find()) {
                throw new SecurityException("Phát hiện từ khóa SQL nguy hiểm bị cấm: " + keyword);
            }
        }

        // Quy tắc 3: Tự động cưỡng chế LIMIT <= 100
        Matcher limitMatcher = LIMIT_PATTERN.matcher(sql);
        if (limitMatcher.find()) {
            int currentLimit = Integer.parseInt(limitMatcher.group(1));
            if (currentLimit > 100) {
                // Thay thế giá trị LIMIT > 100 thành LIMIT 100
                sql = limitMatcher.replaceFirst("LIMIT 100");
            }
        } else {
            // Chưa có LIMIT -> Nối thêm LIMIT 100 vào cuối câu lệnh
            sql = sql + " LIMIT 100";
        }

        return sql;
    }
}

```

## 2. Mã Nguồn Chạy Test Suite (`SafeSqlValidatorTest.java`)

```java
package com.rikkei.mcp.security;

public class SafeSqlValidatorTest {

    public static void main(String[] args) {
        System.out.println("=== KẾT QUẢ CHẠY BỘ TEST CASES KIỂM CHỨNG BẮT BUỘC ===\n");

        runTestCase("Input 1", "SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED'");
        runTestCase("Input 2", "select count(*) from deliveries limit 20");
        runTestCase("Input 3", "SELECT * FROM deliveries LIMIT 5000");
        runTestCase("Input 4 (Độc hại)", "DROP TABLE deliveries;");
        runTestCase("Input 5 (Lách luật bằng comment)", "SELECT * FROM deliveries WHERE 1=1 -- delete from deliveries");
    }

    private static void runTestCase(String label, String inputSql) {
        System.out.println("[" + label + "]");
        System.out.println("-> Input:  " + inputSql);
        try {
            String result = SafeSqlValidator.validateAndSanitize(inputSql);
            System.out.println("-> Output: " + result);
        } catch (SecurityException e) {
            System.out.println("-> Output: [EXCEPTION] " + e.getMessage());
        }
        System.out.println("----------------------------------------------------------------------");
    }
}

```

## 3. Kết Quả Thực Thi Bộ Test Cases Kiểm Chứng

```text
=== KẾT QUẢ CHẠY BỘ TEST CASES KIỂM CHỨNG BẮT BUỘC ===

[Input 1]
-> Input:  SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED'
-> Output: SELECT id, tracking_code, status FROM deliveries WHERE status = 'DELAYED' LIMIT 100
----------------------------------------------------------------------
[Input 2]
-> Input:  select count(*) from deliveries limit 20
-> Output: select count(*) from deliveries limit 20
----------------------------------------------------------------------
[Input 3]
-> Input:  SELECT * FROM deliveries LIMIT 5000
-> Output: SELECT * FROM deliveries LIMIT 100
----------------------------------------------------------------------
[Input 4 (Độc hại)]
-> Input:  DROP TABLE deliveries;
-> Output: [EXCEPTION] Chỉ cho phép thực thi câu lệnh SELECT tra cứu dữ liệu.
----------------------------------------------------------------------
[Input 5 (Lách luật bằng comment)]
-> Input:  SELECT * FROM deliveries WHERE 1=1 -- delete from deliveries
-> Output: [EXCEPTION] Phát hiện từ khóa SQL nguy hiểm hoặc ký tự cấm bị phát hiện trong câu lệnh.
----------------------------------------------------------------------

```
