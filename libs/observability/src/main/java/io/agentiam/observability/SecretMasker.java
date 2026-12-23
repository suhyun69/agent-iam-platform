package io.agentiam.observability;

import java.util.regex.Pattern;

/**
 * 로그 한 줄에서 토큰과 비밀번호를 가린다. 실수를 막는 마지막 방어선이므로, 비밀을 로그에 넘기지 않는 것이 먼저다.
 *
 * <p>이름 없이 홀로 적힌 비밀번호처럼 모양으로 구별할 수 없는 값은 가리지 못한다.
 */
public final class SecretMasker {

    static final String MASK = "***";

    /** base64url로 적은 JSON 객체. 점이 없어도 가려야 한 번 훑고 끝난다. */
    private static final Pattern JWT = Pattern.compile("eyJ[\\w-]{5,}+(?:\\.[\\w-]*+)*+");

    private static final Pattern AUTH_SCHEME = Pattern.compile("(?i)\\b(Bearer|Basic|DPoP)(\\s+|%20|\\+)[\\w.~+/=-]{6,}+");

    /** authorization code. 오류 코드와 이름이 같아 URL 매개변수이거나 길 때만 가린다. */
    private static final Pattern CODE = Pattern.compile("((?<=[?&])code=|\\bcode=(?=[\\w-]{40}))[\\w.~%+/=-]++");

    /** 이름이 이 말로 끝나면 값을 가린다. {@code client_secret}, {@code refresh_token}, {@code newPassword}도 걸린다. */
    private static final String KEY = "(?:password|passwd|passphrase|secret|token|assertion|verifier|authorization"
            + "|cookie|credentials|private[_-]?key)";

    /** JSON처럼 따옴표로 감싼 값. 로그가 JSON 안에 JSON을 담으면 따옴표 앞에 역슬래시가 붙는다. */
    private static final Pattern QUOTED = Pattern.compile("(?i)(" + KEY + "\\\\*[\"']?\\s*[:=]\\s*)(?:"
            + "(\\\\\")(?:[^\\\\\"]|\\\\\\\\\\\\\"|\\\\[^\"])*+\\\\\""
            + "|(\")(?:[^\"\\\\]|\\\\.)*+\""
            + "|(')(?:[^'\\\\]|\\\\.)*+')");

    /** 따옴표가 없는 값. 공백이 든 비밀번호도 가리도록 구분 기호가 나올 때까지 지운다. */
    private static final Pattern BARE = Pattern.compile("(?i)(" + KEY + "\\s*[:=]\\s*)(?![\\s\"'\\\\*])[^,;&)\\]}\"'\\\\\\r\\n]++");

    private SecretMasker() {
    }

    public static String mask(String text) {
        var masked = JWT.matcher(text).replaceAll(MASK);
        masked = AUTH_SCHEME.matcher(masked).replaceAll("$1 " + MASK);
        masked = CODE.matcher(masked).replaceAll("$1" + MASK);
        // 따옴표를 남겨 JSON 로그가 깨지지 않게 한다.
        masked = QUOTED.matcher(masked).replaceAll("$1$2$3$4" + MASK + "$2$3$4");
        return BARE.matcher(masked).replaceAll("$1" + MASK);
    }
}
