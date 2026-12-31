
function encodeBase64Url(bytes) {
    return btoa(String.fromCharCode(...bytes))
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");
}

async function createJWT(payload, secret) {
    const encoder = new TextEncoder();

    const header = encodeBase64Url(
        encoder.encode(JSON.stringify({
            alg: "HS256",
            typ: "JWT"
        }))
    );

    const body = encodeBase64Url(
        encoder.encode(JSON.stringify(payload))
    );

    const data = `${header}.${body}`;

    const key = await crypto.subtle.importKey(
        "raw",
        encoder.encode(secret),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
    );

    const signature = await crypto.subtle.sign(
        "HMAC",
        key,
        encoder.encode(data)
    );

    return `${data}.${encodeBase64Url(
        new Uint8Array(signature)
    )}`;
}

export async function onRequestGet(context) {
    const { request, env } = context;
    const url = new URL(request.url);
    const code = url.searchParams.get("code");

    function redirectLogin(reason) {
        return Response.redirect(
            new URL(
                `/login.html?reason=${reason}`,
                request.url
            ).toString(),
            302
        );
    }

    // 1. Kiem tra cau hinh
    if (
        !env.GITHUB_CLIENT_ID ||
        !env.GITHUB_CLIENT_SECRET ||
        !env.SESSION_SECRET
    ) {
        return new Response(
            "OAuth configuration missing",
            { status: 500 }
        );
    }

    // 2. Kiem tra ma xac thuc
    if (!code) {
        return redirectLogin("oauth_cancelled");
    }

    try {
        // 3. Doi authorization code lay access token
        const tokenResponse = await fetch(
            "https://github.com/login/oauth/access_token",
            {
                method: "POST",
                headers: {
                    "Accept": "application/json",
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    client_id: env.GITHUB_CLIENT_ID,
                    client_secret: env.GITHUB_CLIENT_SECRET,
                    code: code,
                    redirect_uri:
                        "https://cloud-security-lab-nhom01-tef.pages.dev/api/callback"
                })
            }
        );

        const tokenData = await tokenResponse.json();

        if (!tokenResponse.ok || !tokenData.access_token) {
            return redirectLogin("token_failed");
        }

        // 4. Lay thong tin tai khoan GitHub
        const userResponse = await fetch(
            "https://api.github.com/user",
            {
                headers: {
                    "Authorization":
                        `Bearer ${tokenData.access_token}`,
                    "Accept": "application/vnd.github+json",
                    "User-Agent": "Cloud-Security-Lab-02"
                }
            }
        );

        const user = await userResponse.json();

        if (
            !userResponse.ok ||
            typeof user.login !== "string" ||
            !user.login
        ) {
            return redirectLogin("token_failed");
        }

        // 5. Tao JWT co thoi han 1 gio
        const now = Math.floor(Date.now() / 1000);

        const payload = {
            username: user.login,
            provider: "github",
            iat: now,
            exp: now + 3600
        };

        const jwt = await createJWT(
            payload,
            env.SESSION_SECRET
        );

        // 6. Luu JWT vao cookie va chuyen huong
        return new Response(null, {
            status: 302,
            headers: {
                "Location": "/admin/",
                "Set-Cookie":
                    `cf_lab_session=${jwt}; ` +
                    "HttpOnly; Secure; SameSite=Lax; " +
                    "Path=/; Max-Age=3600",
                "Cache-Control": "no-store"
            }
        });

    } catch {
        return redirectLogin("token_failed");
    }
}
