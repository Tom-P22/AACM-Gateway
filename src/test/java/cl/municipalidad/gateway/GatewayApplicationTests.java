package cl.municipalidad.gateway;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

@SpringBootTest(properties = "JWT_SECRET=clave-de-prueba-local-para-gateway-valida-hs256")
class GatewayApplicationTests {

	@Test
	void contextLoads() {
	}

}
