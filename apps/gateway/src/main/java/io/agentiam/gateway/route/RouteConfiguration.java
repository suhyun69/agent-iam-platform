package io.agentiam.gateway.route;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.route.RouteLocator;
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
class RouteConfiguration {

    @Bean
    RouteLocator publicRoutes(RouteLocatorBuilder builder, @Value("${agent-iam.upstream.auth}") String auth,
            @Value("${agent-iam.upstream.member}") String member, @Value("${agent-iam.upstream.mcp}") String mcp) {
        var routes = builder.routes();
        for (var route : PublicRoute.values()) {
            var uri = switch (route.upstream()) {
                case AUTH -> auth;
                case MEMBER -> member;
                case MCP -> mcp;
            };
            routes.route(route.name(), r -> r.predicate(route::matches).uri(uri));
        }
        return routes.build();
    }
}
