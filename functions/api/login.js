
export async function onRequestGet(context) {
    const { env } = context;

    // 1. Kiem tra cau hinh OAuth
    if (!env.GITHUB_CLIENT_ID) {
        return new Response(
            "GitHub OAuth configuration missing",
            { status: 500 }
        );
    }

    // 2. Khai bao callback URL
    const redirectUri =
        "https://cloud-security-lab-nhom01-tef.pages.dev/api/callback";

    // 3. Tao URL xac thuc GitHub
    const githubUrl = new URL(
        "https://github.com/login/oauth/authorize"
    );

    githubUrl.searchParams.set(
        "client_id",
        env.GITHUB_CLIENT_ID
    );

    githubUrl.searchParams.set(
        "redirect_uri",
        redirectUri
    );

    githubUrl.searchParams.set(
        "scope",
        "read:user"
    );

    // 4. Chuyen huong den GitHub
    return Response.redirect(
        githubUrl.toString(),
        302
    );
}
