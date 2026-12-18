package burp.modules;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Regression: GET-style GraphQL calls must collapse to one endpoint per host+path. */
class GraphQLExtractorUrlTest {

    @Test
    void queryAndFragmentAreDropped() {
        assertEquals("https://a.example/graphql", GraphQLExtractor.withoutQuery("https://a.example/graphql?query=%7Bme%7D"));
        assertEquals("https://a.example/graphql", GraphQLExtractor.withoutQuery("https://a.example/graphql#x"));
        assertEquals("https://a.example:8443/gql", GraphQLExtractor.withoutQuery("https://a.example:8443/gql"));
    }
}
