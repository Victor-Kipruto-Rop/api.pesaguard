#
# Pagination Utility for List Endpoints
# Supports both limit-offset and cursor-based pagination.
# All list/grid endpoints should use this to prevent returning
# thousands of raw rows in a single API response.
#


def paginate_query(query, request, default_limit: int = 50, max_limit: int = 1000):
    """Apply pagination to a SQLAlchemy query based on request parameters.

    Args:
        query: SQLAlchemy query object
        request: Flask request object
        default_limit: Default number of records to return (default: 50)
        max_limit: Maximum allowed limit to prevent abuse (default: 1000)

    Returns:
        Tuple of (paginated_query, pagination_meta_dict)
    """
    # Parse limit and offset from request args
    limit = request.args.get("limit", default_limit, type=int)
    offset = request.args.get("offset", 0, type=int)

    # Enforce maximum limit
    if limit > max_limit:
        limit = max_limit

    # Ensure positive values
    limit = max(1, min(limit, max_limit))
    offset = max(0, offset)

    # Apply pagination
    total = query.count()
    paginated = query.limit(limit).offset(offset).all()

    # Build pagination metadata
    pages = (total + limit - 1) // limit if total > 0 else 0
    has_next = offset + limit < total
    has_prev = offset > 0

    meta = {
        "total": total,
        "page": (offset // limit) + 1 if limit > 0 else 1,
        "pages": pages,
        "per_page": limit,
        "has_next": has_next,
        "has_prev": has_prev,
        "next_page": (offset // limit) + 2 if has_next else None,
        "prev_page": (offset // limit) if has_prev else None,
    }

    return paginated, meta


def cursor_paginate_query(
    query, request, model, cursor_field: str = "created_at", default_limit: int = 50
):
    """Apply cursor-based pagination to a SQLAlchemy query.

    Cursor-based pagination is preferred for large datasets as it's more
    stable than offset-based pagination when records are being added/removed.

    Args:
        query: SQLAlchemy query object
        request: Flask request object
        model: SQLAlchemy model class
        cursor_field: Field to use for cursor (default: created_at)
        default_limit: Default number of records to return

    Returns:
        Tuple of (paginated_results, next_cursor_or_None)
    """
    limit = min(
        request.args.get("limit", default_limit, type=int), 100
    )

    # Get cursor from request
    cursor = request.args.get("cursor")

    if cursor:
        # Decode cursor and filter records after the cursor
        try:
            cursor_value = float(cursor)
            query = query.filter(getattr(model, cursor_field) < cursor_value)
        except (ValueError, TypeError):
            # Invalid cursor, start from beginning
            pass

    results = query.limit(limit).all()

    # Determine next cursor
    next_cursor = None
    if results:
        last_record = results[-1]
        last_value = getattr(last_record, cursor_field)
        if last_value is not None:
            next_cursor = str(last_value)

    return results, next_cursor
