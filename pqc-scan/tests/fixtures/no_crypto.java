package fr.example.legacy;

import java.util.List;

/** Ressemble a du code crypto sans en etre. */
public final class NoCrypto {

    /** Un objet local nomme comme une fabrique de la JCA. */
    private final Registry MessageDigest = new Registry();

    public String getInstance(String name) {
        return name;
    }

    public String digest(List<String> rows) {
        return String.join(",", rows);
    }

    public String cipher() {
        return "AES/GCM/NoPadding";
    }

    private static final class Registry {
    }
}
