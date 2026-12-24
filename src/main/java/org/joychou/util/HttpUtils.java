package org.joychou.util;

import com.squareup.okhttp.OkHttpClient;
import org.apache.commons.httpclient.HttpClient;
import org.apache.commons.httpclient.methods.GetMethod;
import org.apache.commons.io.IOUtils;
import org.apache.http.HttpResponse;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.config.Registry;
import org.apache.http.config.RegistryBuilder;
import org.apache.http.conn.DnsResolver;
import org.apache.http.conn.socket.ConnectionSocketFactory;
import org.apache.http.conn.socket.PlainConnectionSocketFactory;
import org.apache.http.conn.ssl.SSLConnectionSocketFactory;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.apache.http.impl.conn.PoolingHttpClientConnectionManager;
import org.apache.http.impl.nio.client.CloseableHttpAsyncClient;
import org.apache.http.impl.nio.client.HttpAsyncClients;
import org.apache.http.util.EntityUtils;
import org.jsoup.Jsoup;
import org.joychou.security.SecurityUtil;
import org.joychou.security.ssrf.SSRFChecker;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.imageio.ImageIO;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.net.UnknownHostException;
import java.util.concurrent.*;

/**
 * @author JoyChou 2020-04-06
 */
public class HttpUtils {

    private final static Logger logger = LoggerFactory.getLogger(HttpUtils.class);

    private static final int MAX_REDIRECTS = 5;

    /**
     * Resolver used by the pinned Apache client. The addresses that are validated here are the
     * addresses the socket connects to, so a second (rebinding) DNS answer cannot be used.
     */
    private static final DnsResolver SAFE_DNS_RESOLVER = new DnsResolver() {
        @Override
        public InetAddress[] resolve(String host) throws UnknownHostException {
            InetAddress[] addrs = SSRFChecker.resolveSafeHost(host);
            if (null == addrs) {
                throw new UnknownHostException("Illegal host: " + host);
            }
            return addrs;
        }
    };


    /**
     * Reject any url that is not http/https or whose host resolves to a non public address.
     *
     * @param url http request url
     * @throws IOException when the url is not allowed
     */
    private static void requireSafeUrl(String url) throws IOException {
        if (!SSRFChecker.isSafeHttpUrl(url)) {
            throw new IOException("Illegal url");
        }
    }


    private static boolean isRedirect(int code) {
        return code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
    }


    /**
     * Open a connection to a validated url. Redirects are followed manually and every hop is validated again.
     */
    private static HttpURLConnection openSafeConnection(String url) throws IOException {
        String current = url;
        for (int i = 0; i < MAX_REDIRECTS; i++) {
            requireSafeUrl(current);
            HttpURLConnection conn = (HttpURLConnection) new URL(current).openConnection();
            conn.setInstanceFollowRedirects(false);
            int code = conn.getResponseCode(); // send request
            String location = conn.getHeaderField("Location");
            if (isRedirect(code) && null != location) {
                conn.disconnect();
                current = new URL(new URL(current), location).toString();
                continue;
            }
            return conn;
        }
        throw new IOException("Too many redirects");
    }


    /**
     * Open an input stream of a validated http/https url.
     */
    public static InputStream openStream(String url) throws IOException {
        return openSafeConnection(url).getInputStream();
    }


    private static CloseableHttpClient newSafeHttpClient() {
        Registry<ConnectionSocketFactory> registry = RegistryBuilder.<ConnectionSocketFactory>create()
                .register("http", PlainConnectionSocketFactory.getSocketFactory())
                .register("https", SSLConnectionSocketFactory.getSocketFactory())
                .build();
        return HttpClients.custom()
                .setConnectionManager(new PoolingHttpClientConnectionManager(registry, SAFE_DNS_RESOLVER))
                .build();
    }


    /**
     * Http GET with resolve-and-pin: every connection (including redirects) goes only to validated public addresses.
     */
    public static String safeGet(String url) throws IOException {
        if (!SecurityUtil.isHttp(url)) {
            throw new IOException("Illegal url");
        }
        try (CloseableHttpClient client = newSafeHttpClient()) {
            HttpGet httpGet = new HttpGet(url);
            try (CloseableHttpResponse response = client.execute(httpGet)) { // send request
                return EntityUtils.toString(response.getEntity());
            }
        } catch (IllegalArgumentException e) {
            throw new IOException("Illegal url");
        }
    }

    public static String commonHttpClient(String url) {

        HttpClient client = new HttpClient();
        GetMethod method = null;

        try {
            requireSafeUrl(url);
            method = new GetMethod(url);
            method.setFollowRedirects(false);
            client.executeMethod(method); // send request
            byte[] resBody = method.getResponseBody();
            return new String(resBody);

        } catch (IOException e) {
            return "Error: " + e.getMessage();
        } finally {
            // Release the connection.
            if (null != method) {
                method.releaseConnection();
            }
        }
    }


    public static String request(String url) {
        try {
            return safeGet(url);
        } catch (Exception e) {
            return e.getMessage();
        }
    }


    public static String httpClient(String url) {

        StringBuilder result = new StringBuilder();

        try {

            if (!SecurityUtil.isHttp(url)) {
                throw new IOException("Illegal url");
            }
            CloseableHttpClient client = newSafeHttpClient();
            HttpGet httpGet = new HttpGet(url);
            HttpResponse httpResponse = client.execute(httpGet); // send request
            BufferedReader rd = new BufferedReader(new InputStreamReader(httpResponse.getEntity().getContent()));

            String line;
            while ((line = rd.readLine()) != null) {
                result.append(line);
            }

            return result.toString();

        } catch (Exception e) {
            return e.getMessage();
        }
    }


    public static String URLConnection(String url) {
        try {
            BufferedReader in = new BufferedReader(new InputStreamReader(openStream(url))); //send request
            String inputLine;
            StringBuilder html = new StringBuilder();

            while ((inputLine = in.readLine()) != null) {
                html.append(inputLine);
            }
            in.close();
            return html.toString();
        } catch (Exception e) {
            logger.error(e.getMessage());
            return e.getMessage();
        }
    }


    /**
     * Redirects are followed manually and every hop is validated.
     * UserAgent is Java/1.8.0_102.
     */
    public static String HttpURLConnection(String url) {
        try {
            // Many HttpURLConnection methods can send http request, such as getResponseCode, getHeaderField
            HttpURLConnection conn = openSafeConnection(url);
            InputStream is = conn.getInputStream();
            BufferedReader in = new BufferedReader(new InputStreamReader(is));
            String inputLine;
            StringBuilder html = new StringBuilder();

            while ((inputLine = in.readLine()) != null) {
                html.append(inputLine);
            }
            in.close();
            return html.toString();
        } catch (IOException e) {
            logger.error(e.getMessage());
            return e.getMessage();
        }
    }


    /**
     * Jsoup is a HTML parser about Java.
     *
     * @param url http request url
     */
    public static String Jsoup(String url) {
        try {
            String current = url;
            for (int i = 0; i < MAX_REDIRECTS; i++) {
                requireSafeUrl(current);
                org.jsoup.Connection.Response res = Jsoup.connect(current)
                        .followRedirects(false)
                        .timeout(3000)
                        .cookie("name", "joychou") // request cookies
                        .execute();
                if (isRedirect(res.statusCode()) && res.hasHeader("Location")) {
                    current = new URL(new URL(current), res.header("Location")).toString();
                    continue;
                }
                return res.parse().outerHtml();
            }
            throw new IOException("Too many redirects");
        } catch (IOException e) {
            return e.getMessage();
        }
    }


    /**
     * Redirects are followed manually and every hop is validated.
     *
     * UserAgent is <code>okhttp/2.5.0</code>.
     */
    public static String okhttp(String url) throws IOException {
        OkHttpClient client = new OkHttpClient();
        client.setFollowRedirects(false);
        client.setFollowSslRedirects(false);
        String current = url;
        for (int i = 0; i < MAX_REDIRECTS; i++) {
            requireSafeUrl(current);
            com.squareup.okhttp.Request ok_http = new com.squareup.okhttp.Request.Builder().url(current).build();
            com.squareup.okhttp.Response response = client.newCall(ok_http).execute();
            String location = response.header("Location");
            if (isRedirect(response.code()) && null != location) {
                response.body().close();
                current = new URL(new URL(current), location).toString();
                continue;
            }
            return response.body().string();
        }
        throw new IOException("Too many redirects");
    }


    /**
     * The default setting of followRedirects is true.
     *
     * UserAgent is Java/1.8.0_102.
     *
     * @param url http request url
     */
    public static void imageIO(String url) {
        try {
            URL u = new URL(url);
            String protocol = u.getProtocol();
            if (!"http".equalsIgnoreCase(protocol) && !"https".equalsIgnoreCase(protocol)) {
                // reject file:, jar:, etc. to avoid reading local files
                logger.error("Illegal protocol: " + protocol);
                return;
            }
            // open the validated connection (public addresses only, redirects re-validated)
            try (InputStream is = openStream(url)) {
                ImageIO.read(is); // send request
            }
        } catch (IOException e) {
            logger.error(e.getMessage());
        }

    }


    /**
     * IOUtils which is wrapped by URLConnection can get remote pictures.
     * The default setting of redirection is true.
     *
     * @param url http request url
     */
    public static void IOUtils(String url) {
        try {
            try (InputStream is = openStream(url)) {
                IOUtils.toByteArray(is);
            }
        } catch (IOException e) {
            logger.error(e.getMessage());
        }
    }


    public static String HttpAsyncClients(String url) {
        // redirects are disabled because the async client cannot re-validate each hop
        CloseableHttpAsyncClient httpclient = HttpAsyncClients.custom()
                .setDefaultRequestConfig(RequestConfig.custom().setRedirectsEnabled(false).build())
                .build();
        try {
            requireSafeUrl(url);
            httpclient.start();
            final HttpGet request = new HttpGet(url);
            Future<HttpResponse> future = httpclient.execute(request, null);
            HttpResponse response = future.get(6000, TimeUnit.MILLISECONDS);
            return EntityUtils.toString(response.getEntity());
        } catch (Exception e) {
            return e.getMessage();
        } finally {
            try {
                httpclient.close();
            } catch (Exception e) {
                logger.error(e.getMessage());
            }
        }
    }
}
