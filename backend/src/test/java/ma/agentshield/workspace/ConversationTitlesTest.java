package ma.agentshield.workspace;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class ConversationTitlesTest {
    @Test
    void retireLaPolitesseEtLaPonctuationFinale() {
        assertEquals("Répondre à l'email de Julie Martin", ConversationTitles.fromMessage("Bonjour, peux-tu répondre à l'email de Julie Martin ?"));
        assertEquals("Résume mes 5 derniers e-mails", ConversationTitles.fromMessage("  stp   résume mes 5 derniers e-mails.  "));
    }

    @Test
    void coupeProprementLesMessagesLongs() {
        String t = ConversationTitles.fromMessage("Cherche dans mon Drive tous les documents qui parlent du devis de la société cliente pour le projet de décembre");
        assertTrue(t.length() <= 61, t);
        assertTrue(t.endsWith("…"), t);
        assertTrue(t.startsWith("Cherche dans mon Drive"), t);
    }

    @Test
    void garderLeTitreParDefautSiLeMessageNaPasEteConserve() {
        assertNull(ConversationTitles.fromMessage("[Message not retained]"));
        assertNull(ConversationTitles.fromMessage("   "));
        assertNull(ConversationTitles.fromMessage("Bonjour !"));
        assertNull(ConversationTitles.fromMessage(null));
    }

    @Test
    void neRetirePasUnMotQuiCommenceCommeUnPrefixe() {
        assertEquals("Highlights de la réunion", ConversationTitles.fromMessage("highlights de la réunion"));
    }
}
