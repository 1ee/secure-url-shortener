// Wraps a Zod schema so bad input is rejected at the edge, before it ever
// reaches business logic. This is the primary defense against injection-style
// bugs: nothing downstream should trust unvalidated req.body/query/params.
function validate(schema) {
  return (req, res, next) => {
    const result = schema.safeParse({
      body: req.body,
      query: req.query,
      params: req.params,
    });

    if (!result.success) {
      return res.status(400).json({
        error: 'Validation failed',
        details: result.error.flatten(),
      });
    }

    // Overwrite with parsed/coerced values so handlers get clean data.
    req.body = result.data.body ?? req.body;
    req.query = result.data.query ?? req.query;
    req.params = result.data.params ?? req.params;
    next();
  };
}

module.exports = { validate };
