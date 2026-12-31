
function decodeBase64Url(value) {
    const base64 = value
        .replace(/-/g, "+")
        .replace(/_/g, "/");

    const padded = base64.padEnd(
        Math.ceil(base64.length / 4) * 4,
        "="
    );

    return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}

async function verifyJWT(token, secret) {
    try {
        const parts = token.split(".");

        if (parts.length !== 3 || !secret) {
            return null;
        }

        const [header, payload, signature] = parts;

        const headerData = JSON.parse(
            new TextDecoder().decode(decodeBase64Url(header))
        );

        if (headerData.alg !== "HS256") {
            return null;
        }

        const key = await crypto.subtle.importKey(
            "raw",
            new TextEncoder().encode(secret),
            { name: "HMAC", hash: "SHA-256" },
            false,
            ["verify"]
        );

        const valid = await crypto.subtle.verify(
            "HMAC",
            key,
            decodeBase64Url(signature),
            new TextEncoder().encode(`${header}.${payload}`)
        );

        if (!valid) {
            return null;
        }

        const data = JSON.parse(
            new TextDecoder().decode(decodeBase64Url(payload))
        );

        const now = Math.floor(Date.now() / 1000);

        if (
            !Number.isFinite(data.exp) ||
            data.exp <= now ||
            typeof data.username !== "string" ||
            !data.username ||
            data.provider !== "github"
        ) {
            return null;
        }

        return data;

    } catch {
        return null;
    }
}

export async function onRequest(context) {
    const { request, env, next } = context;

    // 1. Lay cookie phien dang nhap
    const cookies = request.headers.get("Cookie") || "";

    const match = cookies.match(
        /(?:^|;\s*)cf_lab_session=([^;]*)/
    );

    // 2. Chua dang nhap
    if (!match || !match[1]) {
        return Response.redirect(
            new URL(
                "/login.html?reason=unauthenticated",
                request.url
            ).toString(),
            302
        );
    }

    // 3. Kiem tra chu ky va thoi han JWT
    const session = await verifyJWT(
        match[1],
        env.SESSION_SECRET
    );

    if (!session) {
        return Response.redirect(
            new URL(
                "/login.html?reason=invalid_token",
                request.url
            ).toString(),
            302
        );
    }

    // 4. Lay danh sach nguoi dung duoc cap quyen
    const allowedUsers = (env.ALLOWED_USERS || "")
        .split(",")
        .map(user => user.trim().toLowerCase())
        .filter(Boolean);

    // 5. Kiem tra quyen truy cap
    if (!allowedUsers.includes(
        session.username.toLowerCase()
    )) {
        return new Response(
            `403 Forbidden\nUser: ${session.username}\nMSSV: 22204004`,
            {
                status: 403,
                headers: {
                    "Content-Type": "text/plain; charset=UTF-8",
                    "Cache-Control": "no-store"
                }
            }
        );
    }

    // 6. Cho phep truy cap
    return next();
}
