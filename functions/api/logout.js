
export async function onRequestGet(context) {

    // Xoa cookie phien dang nhap
    return new Response(null, {
        status: 302,
        headers: {
            "Location": "/",
            "Set-Cookie":
                "cf_lab_session=; " +
                "HttpOnly; Secure; SameSite=Lax; " +
                "Path=/; Max-Age=0",
            "Cache-Control": "no-store"
        }
    });
}
