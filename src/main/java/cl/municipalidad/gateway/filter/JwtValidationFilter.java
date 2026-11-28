package cl.municipalidad.gateway.filter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;

import javax.crypto.SecretKey;

import org.springframework.core.annotation.Order;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.PathContainer;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;

@Component
@Order(-1) //Pone en la lista de prioridad que este filtro se ejecute primero
public class JwtValidationFilter extends OncePerRequestFilter {

    private static final PathPattern INTERNAL_PATH =
            PathPatternParser.defaultInstance.parse("/api/v1/{servicio}/internal/{*rest}");

    private static final java.util.Set<String> LECTURAS_ENCARGADO = java.util.Set.of(
            "/api/v1/usuarios/perfil", "/api/v1/canchas", "/api/v1/inventario/catalogo/administracion",
            "/api/v1/reservas/administracion");

    private final SecretKey jwtKey;

    public JwtValidationFilter(@Value("${JWT_SECRET}") String jwtSecret) {
        this.jwtKey = Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        String path = request.getRequestURI();
        String method = request.getMethod();

        if (INTERNAL_PATH.matches(PathContainer.parsePath(path))) {
            rebotarPeticion(response, "Ruta no encontrada", HttpStatus.NOT_FOUND);
            return;
        }

        System.out.println("[JWT FILTER] " + method + " " + path);
        //  Rutas públicas que se saltan la validación

        if (path.startsWith("/swagger-ui") 
        || path.contains("v3/api-docs") 
        || path.contains("/doc/")
        || path.equals("/favicon.ico")) {
            
            filterChain.doFilter(request, response);
            return;
        }

        if (path.startsWith("/api/v1/auth")) {
            filterChain.doFilter(request, response);
            return;
        }

        if ("POST".equalsIgnoreCase(method) && (path.equals("/api/v1/usuarios")
                || path.equals("/api/v1/usuarios/credenciales/solicitar")
                || path.equals("/api/v1/usuarios/credenciales/restablecer"))) {
            filterChain.doFilter(request, response);
            return;
        }

        if ("GET".equals(method) && ("/api/v1/canchas/catalogo".equals(path)
                || "/api/v1/inventario/catalogo".equals(path)
                || "/api/v1/usuarios/noticias".equals(path)
                || "/api/v1/pagos/webpay/tarifa".equals(path))) {
            filterChain.doFilter(request, response);
            return;
        }

        if ("/api/v1/pagos/webpay/retorno".equals(path) && ("GET".equals(method) || "POST".equals(method))) {
            filterChain.doFilter(request, response);
            return;
        }

        // Revisión de cabeceras
        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (authHeader == null) {
            rebotarPeticion(response, "Falta cabecera Authorization", HttpStatus.UNAUTHORIZED);
            return;
        }
        if (!authHeader.startsWith("Bearer ")) {
            rebotarPeticion(response, "Formato de token incorrecto", HttpStatus.UNAUTHORIZED);
            return;
        }

        String tokenPuro = authHeader.substring(7);

        String userEmail;
        // Validación JWT
        try {
            var claims = Jwts.parser()
                    .verifyWith(jwtKey)
                    .build()
                    .parseSignedClaims(tokenPuro)
                    .getPayload();

            userEmail = claims.get("email", String.class);
            var roles = claims.get("roles", List.class);
            if (roles != null && roles.contains("ENCARGADO")
                    && (!"GET".equals(method) || !LECTURAS_ENCARGADO.contains(path))) {
                rebotarPeticion(response, "El encargado solo puede consultar el catálogo y las reservas", HttpStatus.FORBIDDEN);
                return;
            }
        } catch (Exception e) {
            rebotarPeticion(response, "Token invalido o vencido", HttpStatus.UNAUTHORIZED);
            return;
        }

        HttpServletRequest wrappedRequest = new HttpServletRequestWrapper(request) {
            @Override
            public String getHeader(String name) {
                if ("X-User-Email".equalsIgnoreCase(name)) {
                    return userEmail;
                }
                return super.getHeader(name);
            }

            @Override
            public Enumeration<String> getHeaders(String name) {
                if ("X-User-Email".equalsIgnoreCase(name)) {
                    return Collections.enumeration(Collections.singletonList(userEmail));
                }
                return super.getHeaders(name);
            }

            @Override
            public Enumeration<String> getHeaderNames() {
                List<String> names = Collections.list(super.getHeaderNames());
                names.add("X-User-Email");
                return Collections.enumeration(names);
            }
        };

        filterChain.doFilter(wrappedRequest, response);
    }

    // Método auxiliar para rechazar la petición síncrona
    private void rebotarPeticion(HttpServletResponse response, String mensaje, HttpStatus status) throws IOException {
        response.setStatus(status.value());
        response.setHeader("X-Gateway-Error", mensaje);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\": \"" + mensaje + "\"}");
        
        System.out.println("[GATEWAY SHIELD] Acceso Denegado: " + mensaje);
    }
}
