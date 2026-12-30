[SerpApi](https://serpapi.com/) provides web and news search results for Cyberbro analysis.

1. Sign in to SerpApi and copy your key from the [API key page](https://serpapi.com/manage-api-key).
2. Set `SERPAPI_API_KEY` in Cyberbro's `.env` or deployment environment.
3. Select **SerpApi** in the GUI or include `serpapi` in the `engines` list of an API request.

The default SerpApi engine is `google`. To use a different search engine, set `SERPAPI_ENGINE`, for example to `search_index` for web results or `google_news` for news results. Cyberbro reads organic and news result lists from the first page.

!!! info
    When you select this engine, Cyberbro sends the observable to SerpApi as a quoted search query. Only use it with observables you can share with SerpApi.
