package com.dpi;

/**
 * Application classification types.
 */
public enum AppType {
    UNKNOWN("Unknown"),
    HTTP("HTTP"),
    HTTPS("HTTPS"),
    DNS("DNS"),
    TLS("TLS"),
    QUIC("QUIC"),
    GOOGLE("Google"),
    FACEBOOK("Facebook"),
    YOUTUBE("YouTube"),
    TWITTER("Twitter/X"),
    INSTAGRAM("Instagram"),
    NETFLIX("Netflix"),
    AMAZON("Amazon"),
    MICROSOFT("Microsoft"),
    APPLE("Apple"),
    WHATSAPP("WhatsApp"),
    TELEGRAM("Telegram"),
    TIKTOK("TikTok"),
    SPOTIFY("Spotify"),
    ZOOM("Zoom"),
    DISCORD("Discord"),
    GITHUB("GitHub"),
    CLOUDFLARE("Cloudflare");

    private final String displayName;

    AppType(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }

    public static AppType fromSni(String sni) {
        if (sni == null || sni.isEmpty()) return UNKNOWN;
        String lower = sni.toLowerCase();

        if (lower.contains("youtube") || lower.contains("googlevideo") || lower.contains("youtu.be")) return YOUTUBE;
        if (lower.contains("google") || lower.contains("gstatic") || lower.contains("googleapis")) return GOOGLE;
        if (lower.contains("facebook") || lower.contains("fbcdn") || lower.contains("fb.com")) return FACEBOOK;
        if (lower.contains("instagram") || lower.contains("cdninstagram")) return INSTAGRAM;
        if (lower.contains("twitter") || lower.contains("twimg") || lower.contains("x.com")) return TWITTER;
        if (lower.contains("netflix") || lower.contains("nflx")) return NETFLIX;
        if (lower.contains("amazon") || lower.contains("aws")) return AMAZON;
        if (lower.contains("microsoft") || lower.contains("office") || lower.contains("live.com") || lower.contains("azure")) return MICROSOFT;
        if (lower.contains("apple") || lower.contains("icloud") || lower.contains("itunes")) return APPLE;
        if (lower.contains("whatsapp")) return WHATSAPP;
        if (lower.contains("telegram") || lower.contains("t.me")) return TELEGRAM;
        if (lower.contains("tiktok") || lower.contains("tiktokcdn") || lower.contains("musical.ly")) return TIKTOK;
        if (lower.contains("spotify") || lower.contains("scdn.co")) return SPOTIFY;
        if (lower.contains("zoom")) return ZOOM;
        if (lower.contains("discord") || lower.contains("discordapp")) return DISCORD;
        if (lower.contains("github") || lower.contains("githubusercontent")) return GITHUB;
        if (lower.contains("cloudflare")) return CLOUDFLARE;

        return HTTPS;
    }

    public static AppType fromString(String name) {
        if (name == null) return UNKNOWN;
        String norm = name.trim().toLowerCase();
        for (AppType app : values()) {
            if (app.name().toLowerCase().equals(norm) || app.displayName.toLowerCase().equals(norm)) {
                return app;
            }
        }
        if (norm.equals("twitter") || norm.equals("x")) return TWITTER;
        return UNKNOWN;
    }
}
