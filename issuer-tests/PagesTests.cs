namespace Chord.Account.Issuer.Tests;

/// <summary>The static pages Chord sends the browser to after an error. Which page a sign-in lands on is Chord's choice, so the tests hold the wording each page has.</summary>
public sealed class PagesTests
{
    [Fact]
    public void The_cancelled_page_says_Chord_works_on_this_machine_only()
    {
        var page = Page("cancelled");

        Assert.Contains("<h1>Sign-in cancelled</h1>", page);
        Assert.Contains("Chord works as before, on this machine only.", page);
    }

    [Fact]
    public void The_unchanged_page_holds_for_a_sign_in_that_names_its_account()
    {
        var page = Page("unchanged");

        Assert.Contains("<h1>Nothing was changed</h1>", page);
        Assert.Contains("This machine is still signed in and syncs as before.", page);
        Assert.DoesNotContain("on this machine only", page);
        Assert.DoesNotContain("cancelled", page, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void The_phone_page_says_to_scan_from_Chord()
    {
        var page = Page("phone");

        Assert.Contains("open the Chord app on this phone and scan the code from there", page);
        Assert.DoesNotContain("<script", page, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void The_design_sends_a_named_sign_in_s_errors_to_the_unchanged_page_and_the_others_to_the_cancelled_page()
    {
        var design = File.ReadAllText(Path.Combine(Root(), "docs", "design.md"));

        Assert.Contains("`/unchanged` when the error answers a sign-in that names its account", design);
        Assert.Contains("answered with the error `no_account` to Chord's loopback, which sends the browser to `/unchanged`", design);
        Assert.Contains("`/cancelled` when the response is an error", design);
    }

    private static string Page(string name) => File.ReadAllText(Path.Combine(Root(), "pages", name + ".html"));

    private static string Root()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "global.json")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ?? throw new InvalidOperationException("The repository root was not found.");
    }
}
