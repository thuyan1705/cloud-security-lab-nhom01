export async function onRequest(context) {
    const { request, env, next } = context;

    // 1. Lay cookie phien dang nhap
    const cookies = request.headers.get("Cookie") || "";

    const match = cookies.match(
        /(?:^|;\s*)cf_lab_session=([^;]*)/
    );

    // Ham chuyen huong an toan
    function redirectLogin(reason) {
        return new Response(null, {
            status: 302,
            headers: {
                "Location": new URL(
                    `/login.html?reason=${reason}`,
                    request.url
                ).toString(),
                "Cache-Control": "no-store"
            }
        });
    }

    // 2. Chua dang nhap
    if (!match || !match[1]) {
        return redirectLogin("unauthenticated");
    }

    // 3. Kiem tra chu ky va thoi han JWT
    const session = await verifyJWT(
        match[1],
        env.SESSION_SECRET
    );

    if (!session) {
        return redirectLogin("invalid_token");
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

    // 6. Cho phep truy cap va ngan luu cache
    const response = await next();

    const secureResponse = new Response(
        response.body,
        response
    );

    secureResponse.headers.set(
        "Cache-Control",
        "no-store"
    );

    return secureResponse;
}
