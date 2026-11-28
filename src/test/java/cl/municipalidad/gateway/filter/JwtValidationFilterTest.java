package cl.municipalidad.gateway.filter;

import java.nio.charset.StandardCharsets;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

class JwtValidationFilterTest {

    private static final String JWT_SECRET = "clave-de-prueba-local-para-gateway-valida-hs256";
    private final JwtValidationFilter filter = new JwtValidationFilter(JWT_SECRET);
    private final MockHttpServletResponse response = new MockHttpServletResponse();
    private final MockFilterChain chain = new MockFilterChain();

    @Test
    void noPublicaRutasInternas() throws Exception {
        filter.doFilter(new MockHttpServletRequest("GET", "/api/v1/usuarios/internal/recurso"), response, chain);

        assertEquals(404, response.getStatus());
        assertNull(chain.getRequest());
    }

    @Test
    void permiteDocumentacionYLoginSinToken() throws Exception {
        for (String path : new String[] {"/swagger-ui/index.html", "/api/v1/auth/login", "/favicon.ico"}) {
            chain.reset();
            filter.doFilter(new MockHttpServletRequest("GET", path), response, chain);
            assertNotNull(chain.getRequest());
        }
    }

    @Test
    void permiteListarElCatalogoSinToken() throws Exception {
        for (String path : new String[] {"/api/v1/canchas/catalogo", "/api/v1/inventario/catalogo"}) {
            chain.reset();
            filter.doFilter(new MockHttpServletRequest("GET", path), response, chain);
            assertNotNull(chain.getRequest());
        }
    }

    @Test
    void elCatalogoPublicoNoHabilitaEscriturasNiReservas() throws Exception {
        for (String path : new String[] {"/api/v1/canchas/catalogo", "/api/v1/inventario/catalogo", "/api/v1/inventario/asignar", "/api/v1/reservas"}) {
            var result = new MockHttpServletResponse();
            filter.doFilter(new MockHttpServletRequest("POST", path), result, chain);
            assertEquals(401, result.getStatus());
            assertNull(chain.getRequest());
        }
    }

    @Test
    void webpaySoloExponeTarifaYRetornoSinSesion() throws Exception {
        String base = "/api/v1/pagos/webpay";
        for (String method : new String[] {"GET", "POST"}) {
            chain.reset();
            filter.doFilter(new MockHttpServletRequest(method, base + "/retorno"), response, chain);
            assertNotNull(chain.getRequest());
        }
        chain.reset();
        filter.doFilter(new MockHttpServletRequest("GET", base + "/tarifa"), response, chain);
        assertNotNull(chain.getRequest());
        for (String path : new String[] {"/reservas/1", "/confirmar/orden", "/tarifa"}) {
            chain.reset();
            var result = new MockHttpServletResponse();
            filter.doFilter(new MockHttpServletRequest("POST", base + path), result, chain);
            assertEquals(401, result.getStatus());
            assertNull(chain.getRequest());
        }
    }

    @Test
    void encargadoSoloPuedeLeerElPanelOperativo() throws Exception {
        String token = Jwts.builder().subject("Encargado")
                .claim("roles", java.util.List.of("ENCARGADO")).claim("email", "encargado@example.com")
                .signWith(Keys.hmacShaKeyFor(JWT_SECRET.getBytes(StandardCharsets.UTF_8))).compact();
        var read = new MockHttpServletRequest("GET", "/api/v1/reservas/administracion");
        read.addHeader("Authorization", "Bearer " + token);
        filter.doFilter(read, response, chain);
        assertNotNull(chain.getRequest());

        chain.reset();
        var write = new MockHttpServletRequest("PUT", "/api/v1/reservas/administracion/1/cancelar");
        write.addHeader("Authorization", "Bearer " + token);
        var rejected = new MockHttpServletResponse();
        filter.doFilter(write, rejected, chain);
        assertEquals(403, rejected.getStatus());
        assertNull(chain.getRequest());
    }

    @Test
    void rechazaUnaRutaProtegidaSinToken() throws Exception {
        filter.doFilter(new MockHttpServletRequest("GET", "/api/v1/canchas"), response, chain);

        assertEquals(401, response.getStatus());
        assertEquals("Falta cabecera Authorization", response.getHeader("X-Gateway-Error"));
        assertNull(chain.getRequest());
    }

    @Test
    void rechazaUnaCabeceraQueNoEsBearer() throws Exception {
        var request = new MockHttpServletRequest("GET", "/api/v1/canchas");
        request.addHeader("Authorization", "formato-invalido");
        filter.doFilter(request, response, chain);

        assertEquals(401, response.getStatus());
        assertEquals("Formato de token incorrecto", response.getHeader("X-Gateway-Error"));
        assertNull(chain.getRequest());
    }

    @Test
    void rechazaUnTokenInvalido() throws Exception {
        var request = new MockHttpServletRequest("GET", "/api/v1/canchas");
        request.addHeader("Authorization", "Bearer token-invalido");
        filter.doFilter(request, response, chain);

        assertEquals(401, response.getStatus());
        assertNull(chain.getRequest());
    }

    @Test
    void permiteUnTokenValidoEnUnaRutaProtegida() throws Exception {
        var request = new MockHttpServletRequest("GET", "/api/v1/canchas");
        String token = Jwts.builder().claim("email", "vecino@example.com")
                .signWith(Keys.hmacShaKeyFor(JWT_SECRET.getBytes(StandardCharsets.UTF_8))).compact();
        request.addHeader("Authorization", "Bearer " + token);
        filter.doFilter(request, response, chain);

        assertNotNull(chain.getRequest());
        assertEquals("vecino@example.com",
                ((jakarta.servlet.http.HttpServletRequest) chain.getRequest()).getHeader("X-User-Email"));
    }
}
