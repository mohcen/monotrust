package io.github.mohcen.monotrust.password;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class LeakedPasswordsTest {

    @Test
    void readsCounts() {
        String body = "0018A45C4D1DEF81644B54AB7F969B88D65:12\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\nbroken\r\n";
        assertEquals(12, LeakedPasswords.count(body, "0018A45C4D1DEF81644B54AB7F969B88D65"));
        assertEquals(0, LeakedPasswords.count(body, "00D4F6E8FA6EECAD2A3AA415EEC418D38EC"));
        assertEquals(0, LeakedPasswords.count(body, "FFFF"));
    }
}
