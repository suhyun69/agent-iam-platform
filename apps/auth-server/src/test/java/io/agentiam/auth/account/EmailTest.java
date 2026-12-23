package io.agentiam.auth.account;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class EmailTest {

    @Test
    void trimsAndLowercases() {
        assertThat(Email.normalize(" \tKim.Lee+Tag@Example.TEST ")).contains("kim.lee+tag@example.test");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "a", "a@", "@b.test", "a@b", "a b@c.test", "a@b@c.test", "a@b..test", "a@b.test\u0000",
            "\u212Aim@example.test", "\u0130@example.test", "회원@example.test", "a@b.test\r\nX: 1"})
    void rejectsWhatCannotBeCompared(String input) {
        assertThat(Email.normalize(input)).isEmpty();
    }

    @Test
    void rejectsTooLong() {
        assertThat(Email.normalize("a".repeat(242) + "@example.test")).isEmpty();
        assertThat(Email.normalize("a".repeat(241) + "@example.test")).isPresent();
    }
}
