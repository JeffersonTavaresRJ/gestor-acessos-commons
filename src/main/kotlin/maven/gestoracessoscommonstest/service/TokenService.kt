package maven.gestoracessoscommonstest.service

import io.jsonwebtoken.Claims
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.security.Keys
import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Component
import java.util.Date
import javax.crypto.SecretKey

@Component
class TokenService(
    @Value("\${security.jwt.token.secret}")
    private val secretKey: String,
    @Value("\${security.jwt.token.expiration-ms}")
    private val expirationMs: Long
) {

    private val key: SecretKey
        get() = Keys.hmacShaKeyFor(secretKey.toByteArray())

    fun gerarToken(usuarioID: Int, username: String, roles: MutableSet<String>): String {
        val agora = Date();
        val dataExpiracao = Date(agora.time + expirationMs);

        return Jwts.builder()
            .subject(username)
            //.claim("roles", roles)
            .claims(mapOf("usuarioID" to usuarioID,
                          "roles" to roles))
            .issuedAt(agora)
            .expiration(dataExpiracao)
            .signWith(key)
            .compact()
    }

    fun obterUsername(token: String): String {
        val claims = Jwts.parser()
            .verifyWith(key)
            .build()
            .parseSignedClaims(token)
            .payload

        return claims.subject
    }

    fun obterRoles(token: String): MutableSet<String> {
        return try{
            val claims = Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)
                .payload;

            @Suppress("UNCHECKED_CAST")
            val rolesList = claims.get("roles", List::class.java) as? List<String>;
            rolesList?.toMutableSet()?: mutableSetOf();

        }catch (e: Exception){
            throw Exception("Erro ao extrair roles do token: ${e.message}");
        }
    }

    fun obterUsuarioID(token: String): Int{
        val claims: Claims = Jwts.parser()
            .verifyWith(key)
            .build()
            .parseSignedClaims(token)
            .payload // .payload obtém o corpo do token com os claims

        return claims["usuarioID"].toString().toInt();
    }


    fun validarToken(token: String): Boolean {
        return try {
            Jwts.parser().verifyWith(key).build().parseSignedClaims(token)
            true
        } catch (e: Exception) {
            println("Erro ao validar JWT (${e.javaClass.simpleName}): ${e.message}")
            false
        }
    }
}