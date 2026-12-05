package org.mlmvpn.chat.bridge;

import android.util.Base64;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * MLMCHAT: the no-setup reader for public Telegram channels (T68). A direct, on-device fallback
 * to the Google Apps Script reader (GerehTg + assets/gereh_tg.gs): it fetches the same
 * https://t.me/s/NAME pages the script fetches, gzips and base64s them the same way, and answers
 * in the same JSON shape ({ok,s,z,more,loc} for tg, {ok,r} for tgf/tgs), so GerehTg.pages() and
 * GerehTgParse consume it unchanged.
 * <p>
 * The phone reaches t.me either directly (when the network allows it) or through a rotation of
 * public web/CORS proxies, so Telegram sees those proxies' addresses, not the phone's -- the same
 * privacy property the Google script gave. Free proxies rate-limit and go down; the GAS reader
 * remains the reliable path, this is the zero-setup one.
 * <p>
 * Everything here mirrors assets/gereh_tg.gs (VERSION 4) field for field; a change in Telegram's
 * page is still an app update, never a new script.
 */
final class GerehTgDirect {
    private static final String TAG = "MLMCHAT";
    private static final int MAX_PAGES = 5;
    private static final int MAX_FILES = 8;
    private static final long MAX_BYTES = 2L * 1024 * 1024;
    private static final int SEARCH_MAX = 20;

    private static final Pattern NAME_RE = Pattern.compile("^[A-Za-z][A-Za-z0-9_]{3,31}$");
    private static final Pattern FILE_RE = Pattern.compile("^https://cdn[0-9]{1,3}\\.telesco\\.pe/file/[A-Za-z0-9_.~%=&?/-]{8,2000}$");
    // tg.me's public directory rows: /name , name text, members metric.
    private static final Pattern ROW_RE = Pattern.compile(
            "<a href=\"/([A-Za-z][A-Za-z0-9_]{3,31})\" class=\"rl-row\">[\\s\\S]{0,3000}?" +
            "<span class=\"rl-name-txt\"[^>]{0,80}>([\\s\\S]{0,600}?)</span>[\\s\\S]{0,1500}?" +
            "<span class=\"rl-metric\">([^<]{0,40})</span>");
    private static final Pattern NAME_LINK_RE = Pattern.compile(
            "^(?:@|(?:https?://)?(?:t|telegram)\\.(?:me|dog)/(?:s/)?)?([A-Za-z][A-Za-z0-9_]{3,31})/?$");

    // Public web/CORS proxies, tried in order after a direct attempt. ENCODED = the target URL is
    // URL-encoded and appended; RAW = appended verbatim. Each fetches the target on its server, so
    // the phone's address stays off t.me. They rate-limit and rotate; the GAS reader is the stable one.
    private static final String[] PROXY_ENCODED = {
        "https://api.allorigins.win/raw?url=",
        "https://corsproxy.io/?url=",
    };
    private static final String[] PROXY_RAW = {
        "https://api.codetabs.com/v1/proxy/?quest=",
        "https://thingproxy.freeboard.io/fetch/",
    };

    private static final class Resp {
        int code;
        byte[] body = new byte[0];
        String location = "";
        String contentType = "";
        String contentRange = "";
        long totalSize;
        int bytesIn;
    }

    /** Same envelope the GAS path returns via ChatNode.gasScriptCall: {up, down, r:{...answer...}}. */
    static JSONObject call(JSONObject body, int timeoutS) throws Exception {
        String op = body.optString("op", "");
        long[] ud = new long[2];
        JSONObject answer;
        switch (op) {
            case "ping":
                answer = new JSONObject().put("ok", 1).put("ver", 4).put("kind", "tg");
                break;
            case "tg":
                answer = pages(body, timeoutS, ud);
                break;
            case "tgf":
                answer = files(body, timeoutS, ud);
                break;
            case "tgs":
                answer = search(body, timeoutS, ud);
                break;
            default:
                answer = new JSONObject().put("e", "bad");
                break;
        }
        return new JSONObject().put("up", ud[0]).put("down", ud[1]).put("r", answer);
    }

    // ---- tg: pages of https://t.me/s/NAME, gzipped+base64, newest first -----------------------
    private static JSONObject pages(JSONObject body, int timeoutS, long[] ud) throws Exception {
        String name = body.optString("n", "");
        if (!NAME_RE.matcher(name).matches()) {
            return new JSONObject().put("e", "bad");
        }
        long b = num(body.opt("b"));
        long a = num(body.opt("a"));
        int p = (int) num(body.opt("p"));
        if (b < 0 || a < 0 || p < 0 || (b > 0 && a > 0)) {
            return new JSONObject().put("e", "bad");
        }
        p = Math.max(1, Math.min(MAX_PAGES, p == 0 ? 1 : p));
        JSONArray out = new JSONArray();
        int status = 0;
        String loc = "";
        int more = 0;
        for (int i = 0; i < p; i++) {
            String url = "https://t.me/s/" + name + (b > 0 ? "?before=" + b : (a > 0 ? "?after=" + a : ""));
            // First page: do not follow redirects, so a 302 (no such public channel) is captured
            // the way the GAS captures it. Later pages follow, to land on the page asked for.
            Resp r = fetch(url, i != 0, null, timeoutS, ud);
            if (i == 0) {
                status = r.code;
                if (r.code >= 300 && r.code < 400 && r.location.length() > 0) {
                    loc = r.location.length() > 200 ? r.location.substring(0, 200) : r.location;
                }
            }
            if (r.code != 200) {
                break;
            }
            String html = new String(r.body, StandardCharsets.UTF_8);
            List<Long> ids = ids(html, name);
            more = 0;
            if (ids.isEmpty()) {
                // A channel with no post yet: its name, photo and about, the way the GAS sends it.
                if (i == 0) {
                    out.put(gz(html));
                }
                break;
            }
            long top = max(ids), low = min(ids);
            if ((a > 0 && top <= a) || (b > 0 && low >= b)) {
                break;
            }
            out.put(gz(html));
            if (a > 0) {
                a = top;
            } else {
                if (low <= 1) {
                    break;
                }
                b = low;
            }
            more = 1;
        }
        return new JSONObject().put("ok", 1).put("s", status).put("z", out).put("more", more).put("loc", loc);
    }

    // ---- tgf: up to 8 file ranges from cdnN.telesco.pe -----------------------------------------
    private static JSONObject files(JSONObject body, int timeoutS, long[] ud) throws Exception {
        JSONArray list = body.optJSONArray("i");
        if (list == null || list.length() == 0 || list.length() > MAX_FILES) {
            return new JSONObject().put("e", "bad");
        }
        String[] urls = new String[list.length()];
        long[] froms = new long[list.length()];
        long[] tos = new long[list.length()];
        long total = 0;
        for (int i = 0; i < list.length(); i++) {
            JSONArray it = list.optJSONArray(i);
            if (it == null || it.length() != 3) {
                return new JSONObject().put("e", "bad");
            }
            String u = it.optString(0);
            long from = num(it.opt(1));
            long to = num(it.opt(2));
            if (!FILE_RE.matcher(u).matches() || from < 0 || to < from || to - from + 1 > MAX_BYTES) {
                return new JSONObject().put("e", "bad");
            }
            total += to - from + 1;
            if (total > MAX_BYTES) {
                return new JSONObject().put("e", "bad");
            }
            urls[i] = u;
            froms[i] = from;
            tos[i] = to;
        }
        JSONArray r = new JSONArray();
        for (int i = 0; i < urls.length; i++) {
            long span = tos[i] - froms[i] + 1;
            Resp resp = fetch(urls[i], true, "bytes=" + froms[i] + "-" + tos[i], timeoutS, ud);
            int code = resp.code;
            byte[] bytes = (code == 200 || code == 206) ? resp.body : new byte[0];
            long size = resp.totalSize;
            if (size <= 0 && code == 200) {
                size = bytes.length;
            }
            if (bytes.length > span) {
                byte[] t = new byte[(int) span];
                System.arraycopy(bytes, 0, t, 0, (int) span);
                bytes = t;
            }
            String type = resp.contentType == null ? "" : (resp.contentType.length() > 40 ? resp.contentType.substring(0, 40) : resp.contentType);
            JSONArray one = new JSONArray();
            one.put(code).put(size).put(type).put(bytes.length > 0 ? Base64.encodeToString(bytes, Base64.NO_WRAP) : "");
            r.put(one);
        }
        return new JSONObject().put("ok", 1).put("r", r);
    }

    // ---- tgs: a search of Telegram's public channels ------------------------------------------
    private static JSONObject search(JSONObject body, int timeoutS, long[] ud) throws Exception {
        String q = body.optString("q", "").trim();
        if (q.length() > 64) {
            q = q.substring(0, 64);
        }
        if (q.isEmpty()) {
            return new JSONObject().put("e", "bad");
        }
        JSONArray out = new JSONArray();
        java.util.Set<String> seen = new java.util.HashSet<>();
        Matcher m = NAME_LINK_RE.matcher(q);
        if (m.matches()) {
            JSONArray one = page(m.group(1), timeoutS, ud);
            if (one != null) {
                out.put(one);
                seen.add(one.optString(0).toLowerCase());
            }
        }
        Resp r = fetch("https://tg.me/search?q=" + URLEncoder.encode(q, "UTF-8"), true, null, timeoutS, ud);
        if (r.code == 200) {
            String html = new String(r.body, StandardCharsets.UTF_8);
            Matcher rm = ROW_RE.matcher(html);
            while (rm.find() && out.length() < SEARCH_MAX) {
                String name = rm.group(1);
                String key = name.toLowerCase();
                if (seen.contains(key)) {
                    continue;
                }
                seen.add(key);
                JSONArray row = new JSONArray();
                row.put(name).put(text(rm.group(2)).substring(0, Math.min(128, text(rm.group(2)).length())));
                String metric = text(rm.group(3));
                row.put(metric.substring(0, Math.min(16, metric.length()))).put("d").put("");
                out.put(row);
            }
        }
        // Photos are left empty (ver 4 still tells the phone this reader brings them; the phone
        // shows none for ones it does not already have, the same as a 4-script that found none).
        return new JSONObject().put("ok", 1).put("ver", 4).put("r", out);
    }

    // t.me/NAME, Telegram's public preview: [name, title, members, "t", photoUrl], or null.
    private static JSONArray page(String name, int timeoutS, long[] ud) {
        if (!NAME_RE.matcher(name).matches()) {
            return null;
        }
        Resp r = fetch("https://t.me/" + name, false, null, timeoutS, ud);
        if (r.code != 200) {
            return null;
        }
        String html = new String(r.body, StandardCharsets.UTF_8);
        Matcher t = Pattern.compile("<meta property=\"og:title\" content=\"([^\"]{1,300})\"").matcher(html);
        if (!t.find()) {
            return null;
        }
        String title = t.group(1);
        Matcher e = Pattern.compile("<div class=\"tgme_page_extra\">([\\s\\S]{0,400}?)</div>").matcher(html);
        if (!e.find()) {
            return null;
        }
        String extra = e.group(1);
        if (!Pattern.compile("subscriber|member", Pattern.CASE_INSENSITIVE).matcher(extra).find()) {
            return null;
        }
        Matcher nm = Pattern.compile("([0-9][0-9 ,.]{0,12}[0-9KMkm]?)\\s{0,3}(subscriber|member)", Pattern.CASE_INSENSITIVE).matcher(extra);
        String members = nm.find() ? nm.group(1) : "";
        members = members.replaceAll("\\s+", " ").trim();
        if (members.length() > 16) {
            members = members.substring(0, 16);
        }
        Matcher im = Pattern.compile("<meta property=\"og:image\" content=\"(https://cdn[0-9]{1,3}\\.telesco\\.pe/file/[^\"]{8,1500})\"").matcher(html);
        String img = im.find() ? im.group(1) : "";
        JSONArray row = new JSONArray();
        String tt = text(title);
        row.put(name).put(tt.substring(0, Math.min(128, tt.length()))).put(members).put("t").put(img);
        return row;
    }

    // ---- network ------------------------------------------------------------------------------
    private static Resp fetch(String target, boolean followRedirects, String range, int timeoutS, long[] ud) {
        List<String> attempts = new ArrayList<>();
        attempts.add(target);
        String enc;
        try {
            enc = URLEncoder.encode(target, "UTF-8");
        } catch (java.io.UnsupportedEncodingException uee) {
            enc = target;
        }
        for (String p : PROXY_ENCODED) {
            attempts.add(p + enc);
        }
        for (String p : PROXY_RAW) {
            attempts.add(p + target);
        }
        Resp direct = null;
        for (int i = 0; i < attempts.size(); i++) {
            String u = attempts.get(i);
            HttpURLConnection conn = null;
            try {
                conn = (HttpURLConnection) new URL(u).openConnection();
                conn.setConnectTimeout(15000);
                conn.setReadTimeout(Math.max(20000, timeoutS * 1000));
                conn.setInstanceFollowRedirects(followRedirects);
                conn.setRequestProperty("Accept-Language", "en");
                if (u.startsWith("https://tg.me/")) {
                    conn.setRequestProperty("Referer", "https://tg.me/");
                }
                if (range != null) {
                    conn.setRequestProperty("Range", range);
                }
                int code = conn.getResponseCode();
                Resp r = new Resp();
                r.code = code;
                String loc = conn.getHeaderField("Location");
                if (loc != null) {
                    r.location = loc;
                }
                r.contentType = conn.getContentType() == null ? "" : conn.getContentType();
                String cr = conn.getHeaderField("Content-Range");
                r.contentRange = cr == null ? "" : cr;
                Matcher cm = Pattern.compile("/(\\d+)$").matcher(r.contentRange);
                if (cm.find()) {
                    try {
                        r.totalSize = Long.parseLong(cm.group(1));
                    } catch (NumberFormatException ignore) {
                    }
                }
                if (code >= 200 && code < 400) {
                    InputStream in = conn.getInputStream();
                    ByteArrayOutputStream bo = new ByteArrayOutputStream();
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        bo.write(buf, 0, n);
                        if (bo.size() > 4 * 1024 * 1024) {
                            break;
                        }
                    }
                    in.close();
                    r.body = bo.toByteArray();
                    r.bytesIn = r.body.length;
                } else {
                    try {
                        InputStream err = conn.getErrorStream();
                        if (err != null) {
                            err.close();
                        }
                    } catch (Throwable ignore) {
                    }
                }
                ud[1] += r.bytesIn;
                ud[0] += u.length() + 200;
                if (i == 0) {
                    // The direct attempt is authoritative: a real t.me 302/404 must be reported as-is.
                    return r;
                }
                if (code >= 200 && code < 400) {
                    return r;
                }
                // this proxy failed; try the next
            } catch (Throwable ignore) {
                // network/parse failure on this attempt; try the next
            } finally {
                if (conn != null) {
                    conn.disconnect();
                }
            }
        }
        Resp fail = new Resp();
        fail.code = 0;
        return fail;
    }

    // ---- helpers ------------------------------------------------------------------------------
    private static List<Long> ids(String html, String name) {
        Pattern re = Pattern.compile("data-post=\"" + Pattern.quote(name) + "/(\\d+)\"", Pattern.CASE_INSENSITIVE);
        List<Long> out = new ArrayList<>();
        Matcher m = re.matcher(html);
        while (m.find()) {
            try {
                out.add(Long.parseLong(m.group(1)));
            } catch (NumberFormatException ignore) {
            }
        }
        return out;
    }

    private static String gz(String html) throws Exception {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        try (java.util.zip.GZIPOutputStream gz = new java.util.zip.GZIPOutputStream(bo)) {
            gz.write(html.getBytes(StandardCharsets.UTF_8));
        }
        return Base64.encodeToString(bo.toByteArray(), Base64.NO_WRAP);
    }

    /** A whole number 0 or more; missing is 0, anything else -1 (mirrors the GAS num_). */
    private static long num(Object v) {
        if (v == null || v.equals(JSONObject.NULL)) {
            return 0;
        }
        if (v instanceof Number) {
            double d = ((Number) v).doubleValue();
            if (Double.isFinite(d) && d >= 0 && Math.floor(d) == d) {
                return (long) d;
            }
            return -1;
        }
        String s = String.valueOf(v);
        if (s.isEmpty()) {
            return 0;
        }
        try {
            double d = Double.parseDouble(s);
            if (Double.isFinite(d) && d >= 0 && Math.floor(d) == d) {
                return (long) d;
            }
        } catch (NumberFormatException ignore) {
        }
        return -1;
    }

    private static String text(String h) {
        String s = h == null ? "" : h;
        s = s.replaceAll("<!--[\\s\\S]{0,200}?-->", "");
        s = s.replaceAll("<[^>]{0,400}>", "");
        s = s.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
             .replace("&quot;", "\"");
        s = s.replaceAll("&#0?39;", "'");
        s = s.replaceAll("\\s+", " ").trim();
        return s;
    }

    private static long max(List<Long> xs) {
        long m = Long.MIN_VALUE;
        for (long x : xs) {
            if (x > m) {
                m = x;
            }
        }
        return m;
    }

    private static long min(List<Long> xs) {
        long m = Long.MAX_VALUE;
        for (long x : xs) {
            if (x < m) {
                m = x;
            }
        }
        return m;
    }
}
