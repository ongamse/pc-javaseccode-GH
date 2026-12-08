package org.joychou.util;

import com.squareup.okhttp.OkHttpClient;
import org.apache.commons.httpclient.HttpClient;
import org.apache.commons.httpclient.methods.GetMethod;
import org.apache.commons.io.IOUtils;
import org.apache.http.HttpResponse;
import org.apache.http.client.HttpResponseException;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.apache.http.impl.nio.client.CloseableHttpAsyncClient;
import org.apache.http.impl.nio.client.HttpAsyncClients;
import org.apache.http.util.EntityUtils;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.joychou.security.ssrf.SSRFChecker;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.imageio.ImageIO;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URISyntaxException;
import java.net.URL;
import java.util.concurrent.*;

/**
 * @author JoyChou 2020-04-06
 */
public class HttpUtils {

    private final static Logger logger = LoggerFactory.getLogger(HttpUtils.class);

    /**
     * Max redirects followed by the helpers below. Redirects are never followed automatically:
     * every hop is validated by {@link SSRFChecker#checkAndParseHttpUrl(String)} before it is requested.
     */
    private static final int MAX_REDIRECTS = 5;

    private static boolean isRedirectStatus(int status) {
        return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
    }

    /**
     * Resolve the Location header of a redirect against the url that was requested.
     */
    private static String nextUrl(URL base, String location) throws IOException {
        if (location == null || location.isEmpty()) {
            throw new IOException("Redirect without Location header");
        }
        try {
            return base.toURI().resolve(location).toString();
        } catch (URISyntaxException | IllegalArgumentException e) {
            throw new IOException("Illegal redirect url");
        }
    }

    /**
     * Open a stream for a validated http(s) url. Redirects are followed manually and each hop is
     * checked against the SSRF rules (scheme, public addresses only). The caller must close the stream.
     */
    public static InputStream openCheckedStream(String url) throws IOException {
        String current = url;
        for (int i = 0; i <= MAX_REDIRECTS; i++) {
            URL checked = SSRFChecker.checkAndParseHttpUrl(current);
            HttpURLConnection conn = (HttpURLConnection) checked.openConnection();
            conn.setInstanceFollowRedirects(false);
            int status = conn.getResponseCode(); // send request
            if (isRedirectStatus(status)) {
                String location = conn.getHeaderField("Location");
                conn.disconnect();
                current = nextUrl(checked, location);
                continue;
            }
            return conn.getInputStream();
        }
        throw new IOException("Too many redirects");
    }

    /**
     * Execute a GET with Apache HttpClient. Redirects must be disabled on the client; they are followed here
     * and every hop is checked against the SSRF rules. The caller must close the returned response.
     */
    private static CloseableHttpResponse executeChecked(CloseableHttpClient client, String url) throws IOException {
        String current = url;
        for (int i = 0; i <= MAX_REDIRECTS; i++) {
            URL checked = SSRFChecker.checkAndParseHttpUrl(current);
            HttpGet httpGet;
            try {
                httpGet = new HttpGet(checked.toURI());
            } catch (URISyntaxException e) {
                throw new IOException("Illegal url");
            }
            CloseableHttpResponse response = client.execute(httpGet); // send request
            if (isRedirectStatus(response.getStatusLine().getStatusCode())) {
                org.apache.http.Header location = response.getFirstHeader("Location");
                response.close();
                current = nextUrl(checked, location == null ? null : location.getValue());
                continue;
            }
            return response;
        }
        throw new IOException("Too many redirects");
    }

    private static CloseableHttpClient noRedirectHttpClient() {
        return HttpClients.custom()
                .setDefaultRequestConfig(RequestConfig.custom().setRedirectsEnabled(false).build())
                .build();
    }


    public static String commonHttpClient(String url) {

        HttpClient client = new HttpClient();
        String current = url;

        try {
            for (int i = 0; i <= MAX_REDIRECTS; i++) {
                URL checked = SSRFChecker.checkAndParseHttpUrl(current);
                GetMethod method = new GetMethod(checked.toExternalForm());
                method.setFollowRedirects(false);
                try {
                    client.executeMethod(method); // send request
                    if (isRedirectStatus(method.getStatusCode())) {
                        org.apache.commons.httpclient.Header location = method.getResponseHeader("Location");
                        current = nextUrl(checked, location == null ? null : location.getValue());
                        continue;
                    }
                    byte[] resBody = method.getResponseBody();
                    return new String(resBody);
                } finally {
                    // Release the connection.
                    method.releaseConnection();
                }
            }
            return "Error: Too many redirects";
        } catch (IOException e) {
            return "Error: " + e.getMessage();
        }
    }


    public static String request(String url) {
        try (CloseableHttpClient client = noRedirectHttpClient();
             CloseableHttpResponse response = executeChecked(client, url)) {
            int status = response.getStatusLine().getStatusCode();
            if (status >= 300) {
                throw new HttpResponseException(status, response.getStatusLine().getReasonPhrase());
            }
            return EntityUtils.toString(response.getEntity());
        } catch (Exception e) {
            return e.getMessage();
        }
    }


    public static String httpClient(String url) {

        StringBuilder result = new StringBuilder();

        try (CloseableHttpClient client = noRedirectHttpClient();
             CloseableHttpResponse httpResponse = executeChecked(client, url)) {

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
            BufferedReader in = new BufferedReader(new InputStreamReader(openCheckedStream(url))); //send request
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
     * The default setting of followRedirects is true.
     * UserAgent is Java/1.8.0_102.
     */
    public static String HttpURLConnection(String url) {
        try {
            // http(s) only, redirects are followed manually and each hop is checked.
            InputStream is = openCheckedStream(url);  // send request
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
            for (int i = 0; i <= MAX_REDIRECTS; i++) {
                URL checked = SSRFChecker.checkAndParseHttpUrl(current);
                org.jsoup.Connection.Response res = Jsoup.connect(checked.toExternalForm())
                        .followRedirects(false)
                        .timeout(3000)
                        .cookie("name", "joychou") // request cookies
                        .execute();
                if (isRedirectStatus(res.statusCode())) {
                    current = nextUrl(checked, res.header("Location"));
                    continue;
                }
                Document doc = res.parse();
                return doc.outerHtml();
            }
            return "Too many redirects";
        } catch (IOException e) {
            return e.getMessage();
        }
    }


    /**
     * The default setting of followRedirects is true. The option of followRedirects is true.
     *
     * UserAgent is <code>okhttp/2.5.0</code>.
     */
    public static String okhttp(String url) throws IOException {
        OkHttpClient client = new OkHttpClient();
        client.setFollowRedirects(false);
        client.setFollowSslRedirects(false);
        String current = url;
        for (int i = 0; i <= MAX_REDIRECTS; i++) {
            URL checked = SSRFChecker.checkAndParseHttpUrl(current);
            com.squareup.okhttp.Request ok_http = new com.squareup.okhttp.Request.Builder().url(checked).build();
            com.squareup.okhttp.Response response = client.newCall(ok_http).execute();
            if (isRedirectStatus(response.code())) {
                String location = response.header("Location");
                response.body().close();
                current = nextUrl(checked, location);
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
            // Only remote http(s) pictures; reject file:, jar:, etc. to avoid local file reads.
            String protocol = u.getProtocol();
            if (!"http".equalsIgnoreCase(protocol) && !"https".equalsIgnoreCase(protocol)) {
                logger.error("Illegal url protocol: " + protocol);
                return;
            }
            // Redirects are followed manually and each hop is SSRF checked.
            try (InputStream in = openCheckedStream(url)) {
                ImageIO.read(in); // send request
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
            try (InputStream in = openCheckedStream(url)) {
                IOUtils.toByteArray(in); // send request
            }
        } catch (IOException e) {
            logger.error(e.getMessage());
        }
    }


    public static String HttpAsyncClients(String url) {
        CloseableHttpAsyncClient httpclient = HttpAsyncClients.custom()
                .setDefaultRequestConfig(RequestConfig.custom().setRedirectsEnabled(false).build())
                .build();
        try {
            httpclient.start();
            String current = url;
            for (int i = 0; i <= MAX_REDIRECTS; i++) {
                URL checked = SSRFChecker.checkAndParseHttpUrl(current);
                final HttpGet request = new HttpGet(checked.toURI());
                Future<HttpResponse> future = httpclient.execute(request, null);
                HttpResponse response = future.get(6000, TimeUnit.MILLISECONDS);
                if (isRedirectStatus(response.getStatusLine().getStatusCode())) {
                    org.apache.http.Header location = response.getFirstHeader("Location");
                    current = nextUrl(checked, location == null ? null : location.getValue());
                    continue;
                }
                return EntityUtils.toString(response.getEntity());
            }
            return "Too many redirects";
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
