package maven.gestoracessoscommonstest.config

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import maven.gestoracessoscommonstest.service.TokenService
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter

@Component
class JwtAuthenticationFilter(
    private val tokenService: TokenService
) : OncePerRequestFilter() {

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain
    ) {
        val header = request.getHeader("Authorization")

        if (header != null && header.startsWith("Bearer ")) {
            val token = header.substring(7)

            if (tokenService.validarToken(token)) {

                val username = tokenService.obterUsername(token);

                // Extrai as roles do token (ex: ["ADMIN", "USER"])
                val roles = tokenService.obterRoles(token);

                //Extrai o usuarioID..
                val usuarioID = tokenService.obterUsuarioID(token);

                //cria a classe userPrincipal para passar o id e o e-mail..
                val userPrincipal = UsuarioPrincipal(usuarioID, username);

                // Converte para SimpleGrantedAuthority..
                val authorities = roles.map { role ->
                    SimpleGrantedAuthority(role);
                }

                val authentication = UsernamePasswordAuthenticationToken(
                    userPrincipal,
                    null,
                    authorities
                ).apply {
                    details = WebAuthenticationDetailsSource().buildDetails(request);
                }

                SecurityContextHolder.getContext().authentication = authentication;
            }
        }

        filterChain.doFilter(request, response)
    }
}

data class UsuarioPrincipal(
    val id: Int,
    val email: String
): java.security.Principal{
    override fun getName(): String =email
}