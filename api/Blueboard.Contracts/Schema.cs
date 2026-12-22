using System.Collections.Concurrent;
using System.ComponentModel;
using System.ComponentModel.DataAnnotations;
using System.Linq.Expressions;
using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Schema;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;
using System.Text.RegularExpressions;

namespace Blueboard.Contracts;

/// <summary>A request that failed its contract (missing field, wrong type, out of range). Safe to show the caller.</summary>
public sealed class ContractException(string message) : Exception(message);

/// <summary>
/// One schema source. A request record's constructor parameters, with [Description] and the DataAnnotations
/// constraints on them, produce its JSON Schema (MCP inputSchema and OpenAPI) and its validation, so the two
/// cannot drift: add or remove a parameter and every surface changes together.
/// </summary>
public static class Contract
{
    private static readonly JsonSerializerOptions SchemaOptions = new(BoardJson.Options)
    {
        RespectRequiredConstructorParameters = true,
        RespectNullableAnnotations = true,
        NumberHandling = JsonNumberHandling.Strict,
        TypeInfoResolver = new DefaultJsonTypeInfoResolver(),
    };

    private static readonly JsonElement EmptyObject = ParseEmptyObject();
    private static readonly ConcurrentDictionary<Type, JsonObject> Cache = new();
    private static readonly ConcurrentDictionary<Type, Action<object>> Validators = new();

    private static JsonElement ParseEmptyObject()
    {
        using var doc = JsonDocument.Parse("{}");
        return doc.RootElement.Clone();
    }

    /// <summary>JSON Schema (draft 2020-12, as used by OpenAPI 3.1 and MCP) for a request or response record.</summary>
    public static JsonObject SchemaFor(Type type) => (JsonObject)Cache.GetOrAdd(type, Build).DeepClone();

    public static JsonObject SchemaFor<T>() => SchemaFor(typeof(T));

    private static JsonObject Build(Type type)
    {
        var root = SchemaOptions.GetJsonSchemaAsNode(type, new JsonSchemaExporterOptions { TreatNullObliviousAsNonNullable = true }) as JsonObject
                   ?? new JsonObject { ["type"] = "object" };
        if (root["properties"] is not JsonObject props) root["properties"] = props = new JsonObject();
        foreach (var p in PrimaryConstructor(type).GetParameters())
        {
            var name = JsonNamingPolicy.SnakeCaseLower.ConvertName(p.Name!);
            if (!props.ContainsKey(name)) continue;
            // JsonElement fields export as the boolean schema `true` (anything): give them an object schema to describe.
            if (props[name] is not JsonObject prop) props[name] = prop = new JsonObject();
            Describe(prop, p);
        }
        Inline(root, root);
        return root;
    }

    /// <summary>
    /// The exporter writes a repeated type once and points later uses at it with a document-relative $ref
    /// (e.g. #/properties/root/properties/author). Those break once the schema is embedded elsewhere (OpenAPI
    /// components, MCP), so replace each with a copy of what it points at.
    /// </summary>
    private static void Inline(JsonNode node, JsonObject root)
    {
        switch (node)
        {
            case JsonObject o:
                foreach (var key in o.Select(kv => kv.Key).ToList())
                {
                    if (o[key] is JsonObject child && child["$ref"] is JsonValue r && r.GetValue<string>() is var path && path.StartsWith("#/", StringComparison.Ordinal))
                        o[key] = Resolve(root, path).DeepClone();
                    if (o[key] is { } next) Inline(next, root);
                }
                break;
            case JsonArray a:
                for (var i = 0; i < a.Count; i++)
                {
                    if (a[i] is JsonObject child && child["$ref"] is JsonValue r && r.GetValue<string>() is var path && path.StartsWith("#/", StringComparison.Ordinal))
                        a[i] = Resolve(root, path).DeepClone();
                    if (a[i] is { } next) Inline(next, root);
                }
                break;
        }
    }

    private static JsonNode Resolve(JsonObject root, string pointer)
    {
        JsonNode? n = root;
        foreach (var seg in pointer[2..].Split('/')) n = n is JsonObject o ? o[seg.Replace("~1", "/").Replace("~0", "~")] : n is JsonArray a ? a[int.Parse(seg)] : null;
        return n ?? throw new InvalidOperationException($"unresolved schema ref {pointer}");
    }

    /// <summary>Applies a parameter's [Description] and constraints to its property schema.</summary>
    private static void Describe(JsonObject o, ParameterInfo p)
    {
        var t = Nullable.GetUnderlyingType(p.ParameterType) ?? p.ParameterType;
        if (t == typeof(JsonElement)) { o.Clear(); o["type"] = "object"; }
        if (o.ContainsKey("default") && o["default"] is null) o.Remove("default");
        // Optional fields are simply left out: "or null" only adds noise for agents.
        if (p.HasDefaultValue && o["type"] is JsonArray types)
        {
            var kept = types.Select(x => x!.GetValue<string>()).Where(x => x != "null").ToArray();
            o["type"] = kept.Length == 1 ? kept[0] : new JsonArray(kept.Select(k => (JsonNode)k).ToArray());
        }
        foreach (var a in p.GetCustomAttributes(true))
        {
            switch (a)
            {
                case DescriptionAttribute d: o["description"] = d.Description; break;
                case RangeAttribute r: o["minimum"] = Convert.ToInt64(r.Minimum); o["maximum"] = Convert.ToInt64(r.Maximum); break;
                case StringLengthAttribute s:
                    if (s.MinimumLength > 0) o["minLength"] = s.MinimumLength;
                    o["maxLength"] = s.MaximumLength;
                    break;
                case AllowedValuesAttribute v: o["enum"] = new JsonArray(v.Values.Select(x => (JsonNode?)JsonValue.Create(x?.ToString())).ToArray()); break;
                case RegularExpressionAttribute re: o["pattern"] = re.Pattern; break;
            }
        }
    }

    private static ConstructorInfo PrimaryConstructor(Type t) =>
        t.GetConstructors().OrderByDescending(c => c.GetParameters().Length).First();

    /// <summary>Reads and validates a request from JSON (REST body, query string or MCP tool arguments).</summary>
    public static T Read<T>(JsonElement json) where T : class
    {
        if (json.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null) json = EmptyObject;
        if (json.ValueKind != JsonValueKind.Object) throw new ContractException("expected a JSON object");
        try
        {
            if (json.GetRawText().Contains("\\u0000", StringComparison.Ordinal) && HasNul(json)) throw new ContractException("text must not contain NUL characters");
        }
        catch (InvalidOperationException) { throw new ContractException("text is not valid Unicode"); } // half a surrogate pair
        T value;
        try
        {
            value = json.Deserialize<T>(BoardJson.Input) ?? throw new ContractException("body required");
        }
        catch (JsonException ex)
        {
            throw new ContractException(Explain(ex));
        }
        Validate(value);
        return value;
    }

    /// <summary>PostgreSQL stores no NUL in text or jsonb. JSON can only write one as an escape, so callers look for that first.</summary>
    private static bool HasNul(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.String => e.GetString()!.Contains('\0'),
        JsonValueKind.Array => e.EnumerateArray().Any(HasNul),
        JsonValueKind.Object => e.EnumerateObject().Any(p => p.Name.Contains('\0') || HasNul(p.Value)),
        _ => false,
    };

    /// <summary>Checks a record against the DataAnnotations on its constructor parameters (compiled & cached per type).</summary>
    public static void Validate<T>(T value) where T : class =>
        Validators.GetOrAdd(typeof(T), BuildValidator)(value);

    private static Action<object> BuildValidator(Type type)
    {
        var checks = new List<Action<object>>();
        foreach (var p in PrimaryConstructor(type).GetParameters())
        {
            var attrs = p.GetCustomAttributes<ValidationAttribute>().ToArray();
            if (attrs.Length == 0) continue;
            var prop = type.GetProperty(p.Name!, BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase);
            if (prop is null) continue;
            var name = JsonNamingPolicy.SnakeCaseLower.ConvertName(p.Name!);
            var getter = CompileGetter(type, prop);

            foreach (var a in attrs)
            {
                var err = a switch
                {
                    RangeAttribute r => $"{name} must be {r.Minimum}–{r.Maximum}",
                    StringLengthAttribute s => $"{name} must be {s.MinimumLength}–{s.MaximumLength} characters",
                    AllowedValuesAttribute av => $"{name} must be one of {string.Join(", ", av.Values)}",
                    RegularExpressionAttribute => $"invalid {name}",
                    _ => $"invalid {name}",
                };
                switch (a)
                {
                    case StringLengthAttribute sl when prop.PropertyType == typeof(string):
                    {
                        var min = sl.MinimumLength;
                        var max = sl.MaximumLength;
                        var sGetter = CompileTypedGetter<string?>(type, prop);
                        checks.Add(obj =>
                        {
                            var s = sGetter(obj);
                            if (s is not null && (s.Length < min || s.Length > max))
                                throw new ContractException(err);
                        });
                        break;
                    }
                    case AllowedValuesAttribute av when prop.PropertyType == typeof(string) && av.Values.All(x => x is string):
                    {
                        var set = new HashSet<string>(av.Values.Cast<string>(), StringComparer.Ordinal);
                        var sGetter = CompileTypedGetter<string?>(type, prop);
                        checks.Add(obj =>
                        {
                            var s = sGetter(obj);
                            if (s is not null && !set.Contains(s))
                                throw new ContractException(err);
                        });
                        break;
                    }
                    case RegularExpressionAttribute re when prop.PropertyType == typeof(string):
                    {
                        var rx = new Regex($"^(?:{re.Pattern})$", RegexOptions.Compiled, TimeSpan.FromMilliseconds(200));
                        var sGetter = CompileTypedGetter<string?>(type, prop);
                        checks.Add(obj =>
                        {
                            var s = sGetter(obj);
                            if (s is { Length: > 0 } && !rx.IsMatch(s))
                                throw new ContractException(err);
                        });
                        break;
                    }
                    case RangeAttribute r when prop.PropertyType == typeof(int):
                    {
                        var min = Convert.ToInt32(r.Minimum);
                        var max = Convert.ToInt32(r.Maximum);
                        var iGetter = CompileTypedGetter<int>(type, prop);
                        checks.Add(obj =>
                        {
                            var v = iGetter(obj);
                            if (v < min || v > max) throw new ContractException(err);
                        });
                        break;
                    }
                    case RangeAttribute r when prop.PropertyType == typeof(int?):
                    {
                        var min = Convert.ToInt32(r.Minimum);
                        var max = Convert.ToInt32(r.Maximum);
                        var iGetter = CompileTypedGetter<int?>(type, prop);
                        checks.Add(obj =>
                        {
                            var v = iGetter(obj);
                            if (v.HasValue && (v.Value < min || v.Value > max)) throw new ContractException(err);
                        });
                        break;
                    }
                    default:
                    {
                        var attr = a;
                        checks.Add(obj =>
                        {
                            var v = getter(obj);
                            if (v is not null && !attr.IsValid(v)) throw new ContractException(err);
                        });
                        break;
                    }
                }
            }
        }
        if (checks.Count == 0) return static _ => { };
        if (checks.Count == 1) return checks[0];
        var arr = checks.ToArray();
        return obj =>
        {
            for (var i = 0; i < arr.Length; i++) arr[i](obj);
        };
    }

    private static Func<object, object?> CompileGetter(Type type, PropertyInfo prop)
    {
        var param = Expression.Parameter(typeof(object), "o");
        var access = Expression.Property(Expression.Convert(param, type), prop);
        var box = Expression.Convert(access, typeof(object));
        return Expression.Lambda<Func<object, object?>>(box, param).Compile();
    }

    private static Func<object, TProp> CompileTypedGetter<TProp>(Type type, PropertyInfo prop)
    {
        var param = Expression.Parameter(typeof(object), "o");
        var access = Expression.Property(Expression.Convert(param, type), prop);
        return Expression.Lambda<Func<object, TProp>>(access, param).Compile();
    }

    private static string Explain(JsonException ex)
    {
        var path = ex.Path is { Length: > 2 } p ? p.TrimStart('$', '.') : null;
        if (ex.Message.Contains("missing required properties", StringComparison.Ordinal) ||
            ex.Message.Contains("required", StringComparison.OrdinalIgnoreCase))
        {
            var start = ex.Message.IndexOf("including: ", StringComparison.Ordinal);
            if (start >= 0) return $"missing required field {ex.Message[(start + 11)..].TrimEnd('.').Trim('\'')}";
            if (path is not null) return $"{path} is required";
        }
        return path is null ? "invalid request" : $"invalid {path}";
    }
}
