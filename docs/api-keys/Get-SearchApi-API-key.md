[SearchApi](https://www.searchapi.io) returns Google web search results for Cyberbro analysis. It is a separate engine: it does not need a Google Custom Search key or a search engine ID (CX).

1. Sign up or log in at [searchapi.io](https://www.searchapi.io/).
2. Copy your API key from the dashboard.
3. Set `SEARCHAPI_API_KEY` in your `.env` file or deployment environment.

You can check the key from a terminal:

```bash
curl -s -G "https://www.searchapi.io/api/v1/search" \
  -H "Authorization: Bearer $SEARCHAPI_API_KEY" \
  --data-urlencode "engine=google" \
  --data-urlencode 'q="example.com"' | jq '.error // [.organic_results[]? | {title, link}]'
```

Then select **SearchApi (Google)** in the GUI or use `searchapi` in API requests.

!!! info
    Cyberbro sends the observable to SearchApi as an exact match query, and shows the first page of results.
    Some results come with a Google redirect link instead of the page address. Their title then ends with the name of the site, for example `Title (example.com)`.
