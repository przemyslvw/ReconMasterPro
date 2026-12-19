package burp.utils;

import burp.models.Endpoint;
import burp.models.ReportData;
import burp.models.Secret;
import com.google.gson.*;
import com.google.gson.stream.*;

import java.io.IOException;
import java.time.Instant;

public class JsonReportWriter {

    private static final Gson GSON = new GsonBuilder()
        .registerTypeAdapter(Instant.class, new InstantAdapter())
        .addSerializationExclusionStrategy(new ExcludeFullValue())
        .registerTypeAdapterFactory(new UnknownStatusAsNull())
        .setPrettyPrinting()
        .serializeNulls()
        .create();

    public static String write(ReportData data) {
        return GSON.toJson(data);
    }

    private static class InstantAdapter extends TypeAdapter<Instant> {
        @Override
        public void write(JsonWriter out, Instant value) throws IOException {
            if (value == null) { out.nullValue(); return; }
            out.value(value.toString());
        }
        @Override
        public Instant read(JsonReader in) throws IOException {
            return Instant.parse(in.nextString());
        }
    }

    /**
     * An endpoint seen only as a link has no status (Endpoint.STATUS_UNKNOWN): write null,
     * not -1, which reads like a failed request in the report.
     */
    private static class UnknownStatusAsNull implements TypeAdapterFactory {
        @Override
        @SuppressWarnings("unchecked")
        public <T> TypeAdapter<T> create(Gson gson, com.google.gson.reflect.TypeToken<T> type) {
            if (type.getRawType() != Endpoint.class) return null;
            TypeAdapter<T> delegate = gson.getDelegateAdapter(this, type);
            TypeAdapter<JsonElement> elements = gson.getAdapter(JsonElement.class);
            return new TypeAdapter<T>() {
                @Override
                public void write(JsonWriter out, T value) throws IOException {
                    JsonElement tree = delegate.toJsonTree(value);
                    if (value != null && ((Endpoint) value).statusCode < 0 && tree.isJsonObject()) {
                        tree.getAsJsonObject().add("statusCode", JsonNull.INSTANCE);
                    }
                    elements.write(out, tree);
                }
                @Override
                public T read(JsonReader in) throws IOException {
                    return delegate.read(in);
                }
            };
        }
    }

    // wyklucza pole `fullValue` z Secret — nie trafia do raportu
    private static class ExcludeFullValue implements ExclusionStrategy {
        @Override
        public boolean shouldSkipField(FieldAttributes f) {
            return f.getDeclaringClass() == Secret.class
                && "fullValue".equals(f.getName());
        }
        @Override
        public boolean shouldSkipClass(Class<?> clazz) { return false; }
    }
}
