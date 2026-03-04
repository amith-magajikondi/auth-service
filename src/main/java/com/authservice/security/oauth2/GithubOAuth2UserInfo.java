package com.authservice.security.oauth2;

import java.util.Map;

public class GithubOAuth2UserInfo extends OAuth2UserInfo {

    public GithubOAuth2UserInfo(Map<String, Object> attributes) {
        super(attributes);
    }

    @Override public String getId()    { return String.valueOf(attributes.get("id")); }
    @Override public String getEmail() { return (String) attributes.get("email"); }

    @Override
    public String getFirstName() {
        String name = (String) attributes.get("name");
        if (name == null) return (String) attributes.get("login");
        String[] parts = name.split(" ", 2);
        return parts[0];
    }

    @Override
    public String getLastName() {
        String name = (String) attributes.get("name");
        if (name == null) return null;
        String[] parts = name.split(" ", 2);
        return parts.length > 1 ? parts[1] : null;
    }

    @Override public String getPicture() { return (String) attributes.get("avatar_url"); }
}
