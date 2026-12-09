package org.gommage.tv;

import static org.junit.Assert.*;

import java.util.Arrays;

import org.junit.Test;

public class BridgesTest {
    static final String OBFS4 = "obfs4 1.2.3.4:443 " + "A".repeat(40) + " cert=" + "x".repeat(70) + " iat-mode=0";
    static final String WT = "webtunnel [2001:db8::1]:443 " + "B".repeat(40) + " url=https://ex.com/p ver=0.0.3";

    @Test
    public void parseValidateTarget() {
        assertEquals(Arrays.asList(OBFS4, WT), Bridges.clean("Bridge " + OBFS4 + "\n\n# c\n" + WT + "\n" + OBFS4));
        assertTrue(Bridges.VALID.matcher(OBFS4).matches());
        assertTrue(Bridges.VALID.matcher(WT).matches());
        assertFalse(Bridges.VALID.matcher(OBFS4 + " evil=1").matches());
        assertArrayEquals(new String[]{"1.2.3.4", "443", ""}, Bridges.target(OBFS4));
        assertArrayEquals(new String[]{"ex.com", "443", "tls"}, Bridges.target(WT));
        assertNull(Bridges.target("snowflake 192.0.2.3:80 " + "C".repeat(40)));
        assertEquals("A".repeat(40), Bridges.fingerprint(OBFS4));
    }

    @Test
    public void exitsGoogleAndCircuits() {
        // identity "AAECAwQFBgcICQoLDA0ODxAREhM" is bytes 00..13
        String fp = "000102030405060708090A0B0C0D0E0F10111213";
        assertEquals(fp, Bridges.hex("AAECAwQFBgcICQoLDA0ODxAREhM"));
        String ns = "250+ns/all=\n"
                + "r slow AAECAwQFBgcICQoLDA0ODxAREhM x 2024-01-01 00:00:00 1.1.1.1 9001 0\ns Exit Fast Running\nw Bandwidth=10\n"
                + "r bad ////////////////////////////w x 2024-01-01 00:00:00 2.2.2.2 9001 0\ns BadExit Exit Fast\nw Bandwidth=99\n"
                + "r guard AAAAAAAAAAAAAAAAAAAAAAAAAAA x 2024-01-01 00:00:00 3.3.3.3 9001 0\ns Fast Guard\nw Bandwidth=99\n"
                + "r fast EBESExQVFhcYGRobHB0eHyAhIiM x 2024-01-01 00:00:00 4.4.4.4 9001 0\ns Exit Fast\nw Bandwidth=500 Measured=1\n";
        java.util.List<String[]> ex = Bridges.exits(ns);
        assertEquals(2, ex.size());
        assertEquals("4.4.4.4", ex.get(0)[1]);
        assertArrayEquals(new String[]{fp, "1.1.1.1"}, ex.get(1));

        assertTrue(Bridges.googleBlocked(403, null));
        assertTrue(Bridges.googleBlocked(429, null));
        assertTrue(Bridges.googleBlocked(302, "https://www.google.com/sorry/index?continue=x"));
        assertFalse(Bridges.googleBlocked(302, "https://consent.youtube.com/m"));
        assertFalse(Bridges.googleBlocked(200, null));

        String circ = "250+circuit-status=7 BUILT $AAA~a,$BBB~b," + "$" + fp + "~c PURPOSE=GENERAL\n"
                + "8 BUILT $AAA~a,$CCC~x PURPOSE=GENERAL\n9 EXTENDED $AAA~a PURPOSE=GENERAL\n";
        assertEquals(Arrays.asList("8"), Bridges.staleCircuits(circ, fp));
    }
}
